//! KeyScout `TargetSession` 的取钥交付与取消，对 KeyNexus 真实控制运行期的对照（KF-11 第六部分）。
//!
//! 可信宿主逐次批准（`approve_key_read`），会话编码 `GetKey`，宿主经消费批准与发送准入两道
//! 栅栏写出专用应答帧，再交回会话决定是否交付。核对的规则来自 `get-key.md` 与
//! `04-protocol.md` §4：
//!
//! - 每份批准只换一次读取，只对批准的 grant 与凭证版本有效；
//! - 取钥不占写序号，不改 `rev`，也不解除未知写的阻断；
//! - 取消、本地到期、关闭会话先于交付时，迟到应答只清理；批准已消费，再看须重新批准；
//! - 宿主在发送前发现失效时不发应答并关闭连接，批准同样不恢复；
//! - 两个会话、两种应答顺序互不影响。
//!
//! 只用合成 key；不打印帧，断言失败时也不带出 key。

#[path = "support/nexus_host.rs"]
mod nexus_host;
#[path = "support/scout_controller.rs"]
mod scout_controller;

use std::num::NonZeroU32;

use keynexus_host::{SecretWireFrameBuffer, WireDispatchAction};
use keynexus_types::GrantId;
use keyscout_core::{
    ApiKeyRef, KeyReadApproval, KeyReply, KeyView, Outcome, Reply, RevealBuffer, SessionError,
    WriteIntent, WriteState,
};
use keyscout_types::{AcquireMode, CredentialRev, ErrorCode, Id16, LeaseTtl, Rev};
use nexus_host::{Host, approve_grant, start_host};
use scout_controller::{Controller, seq};

/// 含 `"` 与 `\`，使宿主的转义和会话的还原都被走到。
const KEY_ONE: &[u8] = br#"kf-view-"synthetic\key-one"#;
const KEY_TWO: &[u8] = b"kf-view-synthetic-key-two";
const VIEW_MS: NonZeroU32 = NonZeroU32::new(5_000).unwrap();

/// 可信宿主批准一次读取，经可信通道把 `readId` 与凭证版本交给控制方。
fn approve(host: &Host, grant: GrantId, credential_rev: CredentialRev) -> KeyReadApproval {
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
    KeyReadApproval {
        read_id: Id16::from_bytes(*token.read_id.as_bytes()),
        expected_credential_rev: CredentialRev::new(token.expected_credential_rev).unwrap(),
    }
}

fn start(c: &mut Controller<'_>, approval: KeyReadApproval, reveal: &mut RevealBuffer) -> KeyView {
    let conn = c.conn();
    c.session
        .get_key(conn, approval, VIEW_MS, reveal, &mut c.out)
        .unwrap()
}

/// 把取钥请求交给宿主。`before_send` 在批准已消费、发送准入之前执行。宿主未发应答、直接关闭
/// 连接时返回 `None`。
fn deliver_key(c: &mut Controller<'_>, before_send: impl FnOnce()) -> Option<Vec<u8>> {
    let control = &c.host.control;
    let (_, host_conn) = c.link.unwrap();
    match control.dispatch_wire_frame(host_conn, Some(c.peer), c.out.as_bytes()) {
        WireDispatchAction::PreparedGetKey {
            request_id,
            target,
            mut prepared,
            ..
        } => {
            before_send();
            let mut buffer = SecretWireFrameBuffer::new();
            control
                .handoff_get_key_wire_frame(request_id, &target, &mut prepared, &mut buffer)
                .ok()
                .map(|_| buffer.as_bytes().to_vec())
        }
        WireDispatchAction::SendFrame(bytes) => Some(bytes),
        _ => None,
    }
}

/// 交回应答。不论结果，帧都须清零；只有交付成功时缓冲才有内容。
fn receive_key(
    c: &mut Controller<'_>,
    mut frame: Vec<u8>,
    reveal: &mut RevealBuffer,
) -> Result<KeyReply, SessionError> {
    let conn = c.conn();
    let got = c.session.receive_key(conn, &mut frame, reveal);
    assert!(frame.iter().all(|&b| b == 0), "{}: 应答帧未清零", c.name);
    assert_eq!(
        !reveal.is_empty(),
        matches!(got, Ok(KeyReply::Delivered { .. })),
        "{}: 缓冲与结果不符",
        c.name
    );
    got
}

fn read(
    c: &mut Controller<'_>,
    approval: KeyReadApproval,
    reveal: &mut RevealBuffer,
) -> Result<KeyReply, SessionError> {
    start(c, approval, reveal);
    let frame = deliver_key(c, || ()).expect("宿主未发应答");
    receive_key(c, frame, reveal)
}

fn delivered(view: KeyView, credential_rev: CredentialRev) -> Result<KeyReply, SessionError> {
    Ok(KeyReply::Delivered {
        view,
        credential_rev,
    })
}

const FORBIDDEN: Result<KeyReply, SessionError> = Ok(KeyReply::Refused(ErrorCode::Forbidden));

#[test]
fn key_views_against_the_keynexus_control_runtime() {
    let host = start_host();
    let (grant_one, peer_one) = approve_grant(&host, 0x60);
    let (grant_two, peer_two) = approve_grant(&host, 0x70);
    let admin = host.runtime.local_admin(host.slot_id).unwrap();
    let rev = admin.allow_external(2).unwrap();
    let mut one = Controller::new("one", &host, grant_one, peer_one);
    let mut two = Controller::new("two", &host, grant_two, peer_two);
    let mut reveal_one = RevealBuffer::new();
    let mut reveal_two = RevealBuffer::new();
    assert_eq!(one.connect().1, Reply::Bound);
    assert_eq!(two.connect().1, Reply::Bound);
    let acquired = one.write(WriteIntent::Acquire {
        if_rev: Rev(rev),
        mode: AcquireMode::Unleased,
        ttl: LeaseTtl::from_millis(600_000).unwrap(),
        api_key: ApiKeyRef::new(KEY_ONE).unwrap(),
    });
    let Reply::Settled {
        outcome: Outcome::Acquired { lease_id, .. },
        ..
    } = acquired
    else {
        panic!("one: Acquire 应受理");
    };
    let slot = one.slot();
    let (rev, credential_rev) = (slot.rev, slot.credential_rev.unwrap());
    let mut steps = Vec::new();

    // 交付：内容正确，不占序号，不改 rev。
    let approval = approve(&host, grant_one, credential_rev);
    let view = start(&mut one, approval, &mut reveal_one);
    let frame = deliver_key(&mut one, || ()).unwrap();
    assert_eq!(
        receive_key(&mut one, frame, &mut reveal_one),
        delivered(view, credential_rev)
    );
    assert!(reveal_one.as_bytes() == KEY_ONE, "交付内容与写入的不同");
    assert_eq!(
        one.session.write_state(),
        WriteState::Ready { next: seq(2) }
    );
    let after = one.slot();
    assert_eq!(
        (after.rev, after.credential_rev),
        (rev, Some(credential_rev))
    );
    steps.push("一份批准交付一次，序号与 rev 不变");

    // 同一批准不能再用；旧 key 在发起时已清掉。
    assert_eq!(read(&mut one, approval, &mut reveal_one), FORBIDDEN);
    steps.push("重复使用批准得 FORBIDDEN，缓冲为空");

    // 批准只对原 grant 有效；别人的尝试不消费它。
    let approval = approve(&host, grant_one, credential_rev);
    assert_eq!(read(&mut two, approval, &mut reveal_two), FORBIDDEN);
    assert!(matches!(
        read(&mut one, approval, &mut reveal_one),
        Ok(KeyReply::Delivered { .. })
    ));
    steps.push("别的 grant 不能用这份批准，原 grant 仍可用");

    // 两个会话，两种应答顺序：取消只影响自己。
    for cancelled_first in [true, false] {
        let a = approve(&host, grant_one, credential_rev);
        let b = approve(&host, grant_two, credential_rev);
        let view_one = start(&mut one, a, &mut reveal_one);
        let view_two = start(&mut two, b, &mut reveal_two);
        let frame_one = deliver_key(&mut one, || ()).unwrap();
        let frame_two = deliver_key(&mut two, || ()).unwrap();
        assert!(!two.session.cancel_key(view_one));
        assert!(one.session.cancel_key(view_one));
        let (got_one, got_two);
        if cancelled_first {
            got_one = receive_key(&mut one, frame_one, &mut reveal_one);
            got_two = receive_key(&mut two, frame_two, &mut reveal_two);
        } else {
            got_two = receive_key(&mut two, frame_two, &mut reveal_two);
            got_one = receive_key(&mut one, frame_one, &mut reveal_one);
        }
        assert_eq!(got_one, Ok(KeyReply::Cancelled));
        assert_eq!(got_two, delivered(view_two, credential_rev));
        assert!(reveal_two.as_bytes() == KEY_ONE);
        // 连接照常可用，但已取消的批准不恢复。
        assert_eq!(read(&mut one, a, &mut reveal_one), FORBIDDEN);
    }
    steps.push("两种应答顺序下，取消的一方只清理，另一方照常交付");

    // 本地到期。
    let approval = approve(&host, grant_one, credential_rev);
    start(&mut one, approval, &mut reveal_one);
    let frame = deliver_key(&mut one, || ()).unwrap();
    one.clock.advance(u64::from(VIEW_MS.get()));
    assert_eq!(
        receive_key(&mut one, frame, &mut reveal_one),
        Ok(KeyReply::Expired)
    );
    assert_eq!(read(&mut one, approval, &mut reveal_one), FORBIDDEN);
    steps.push("本地到期的应答只清理，批准已消费");

    // 宿主侧批准到期：30 秒。连接空闲 30 秒也会被关闭，所以分两段走，中间各读一次快照。
    let approval = approve(&host, grant_one, credential_rev);
    host.clock.advance(15_000);
    one.slot();
    two.slot();
    host.clock.advance(15_000);
    assert_eq!(read(&mut one, approval, &mut reveal_one), FORBIDDEN);
    steps.push("宿主侧批准 30 秒后得 FORBIDDEN");

    // 应答丢失：断线结束查看，重连不补发，旧批准不恢复。
    let approval = approve(&host, grant_one, credential_rev);
    let view = start(&mut one, approval, &mut reveal_one);
    let _lost = deliver_key(&mut one, || ()).unwrap();
    one.lose();
    assert!(!one.session.cancel_key(view));
    assert_eq!(one.connect().1, Reply::Bound);
    assert_eq!(read(&mut one, approval, &mut reveal_one), FORBIDDEN);
    steps.push("应答丢失后重连，旧批准不能再取");

    // 消费批准之后、发送之前换了 key：宿主不发应答并关闭连接。
    let approval = approve(&host, grant_one, credential_rev);
    start(&mut one, approval, &mut reveal_one);
    let none = deliver_key(&mut one, || {
        let reply = two.write(WriteIntent::Acquire {
            if_rev: Rev(rev),
            mode: AcquireMode::Replace,
            ttl: LeaseTtl::from_millis(60_000).unwrap(),
            api_key: ApiKeyRef::new(KEY_TWO).unwrap(),
        });
        assert!(matches!(
            reply,
            Reply::Settled {
                outcome: Outcome::Acquired { .. },
                ..
            }
        ));
    });
    assert!(none.is_none(), "发送准入应拒绝旧值");
    one.lose();
    assert!(reveal_one.is_empty());
    assert_eq!(one.connect().1, Reply::Bound);
    assert_eq!(read(&mut one, approval, &mut reveal_one), FORBIDDEN);
    let slot = one.slot();
    let new_credential_rev = slot.credential_rev.unwrap();
    assert!(new_credential_rev > credential_rev);
    steps.push("发送前凭证已换：宿主关闭连接，批准不恢复");

    // 未知写不妨碍取钥，取钥也不结算它。
    let renew = WriteIntent::Renew {
        if_rev: Rev(slot.rev),
        lease_id,
        ttl: LeaseTtl::from_millis(60_000).unwrap(),
    };
    let pending = one.encode_write(renew);
    one.lose();
    assert_eq!(one.connect().1, Reply::Bound);
    let approval = approve(&host, grant_one, new_credential_rev);
    assert!(matches!(
        read(&mut one, approval, &mut reveal_one),
        Ok(KeyReply::Delivered { .. })
    ));
    assert!(reveal_one.as_bytes() == KEY_TWO, "应为新 key");
    assert_eq!(
        one.session.write_state(),
        WriteState::Unknown { seq: pending }
    );
    steps.push("未知写期间仍可取钥，写阻断不变");

    // 关闭会话先于交付。
    let approval = approve(&host, grant_one, new_credential_rev);
    start(&mut one, approval, &mut reveal_one);
    let frame = deliver_key(&mut one, || ()).unwrap();
    one.session.close();
    assert_eq!(
        receive_key(&mut one, frame, &mut reveal_one),
        Err(SessionError::Closed)
    );
    steps.push("关闭会话后迟到应答只清理");

    for step in &steps {
        println!("ok  {step}");
    }
    println!(
        "KeyScout key views vs KeyNexus control runtime: {}/{} steps",
        steps.len(),
        steps.len()
    );
}
