//! <summary>KF-12 的宿主交接合同。以手动时钟和合成对端驱动，不启动监听或平台传输。</summary>

use super::*;
use keynexus_host::wire::{WireConnection, WirePhase};
use keynexus_types::{NexusError, RuntimeLifecycleState};

struct Fixture {
    host: LocalNexusRuntime,
    control: ControlRuntime,
    clock: Arc<ManualClock>,
    peer: VerifiedPeerIdentity,
    target: TargetAddress,
    grant: GrantId,
}

impl Fixture {
    /// <summary>每例使用独立运行期、合成对端和授权。时钟初始读数为 10,000 毫秒。</summary>
    fn new() -> Self {
        let policy = SlotAccessPolicy {
            visibility: SlotVisibility::Public,
            discover: true,
            pair: true,
            inspect: true,
            write_credential: true,
            get_key: false,
            preview_config: true,
            write_config: true,
        };
        let (host, control, clock, profile, slot, target) = make_host_and_control(policy);
        let (grant, peer, _) = approve_full_grant(&control, &profile, slot, 31, 32, 33, false);
        Self {
            host,
            control,
            clock,
            peer,
            target,
            grant,
        }
    }

    /// <summary>模拟平台适配器完成身份核验并交回已核验对端。</summary>
    fn handshake(&self) -> WireConnection {
        let mut connection = self.control.accept_wire_connection().unwrap();
        connection.finish_handshake(self.peer).unwrap();
        connection
    }

    /// <summary>完整走过首帧接收、绑定和应答写回。</summary>
    fn bound(&self) -> WireConnection {
        let mut connection = self.handshake();
        let bind = self.frame(1, "BindTarget");
        assert_eq!(connection.receive(&bind), Ok(bind.len()));
        assert_eq!(reply(&mut connection), r#"{"id":"1","result":{}}"#);
        connection.finish_write().unwrap();
        connection
    }

    /// <summary>在同一控制期和目标上绑定独立授权，返回该连接与授权编号。</summary>
    fn another_grant(&self, seed: u8) -> (WireConnection, GrantId) {
        let (grant, peer, _) = approve_full_grant(
            &self.control,
            &self.target.profile_id,
            self.target.slot_id,
            seed,
            seed + 1,
            seed + 2,
            false,
        );
        let mut connection = self.control.accept_wire_connection().unwrap();
        connection.finish_handshake(peer).unwrap();
        let bind = build_request_frame(1, "BindTarget", &self.target, grant, "{}");
        connection.receive(&bind).unwrap();
        assert_eq!(reply(&mut connection), r#"{"id":"1","result":{}}"#);
        connection.finish_write().unwrap();
        (connection, grant)
    }

    /// <summary>为另一份授权准备就绪前的第一条查询。</summary>
    fn another_reader(&self) -> (WireConnection, Vec<u8>) {
        let (connection, grant) = self.another_grant(41);
        let query = build_request_frame(2, "GetSlot", &self.target, grant, "{}");
        (connection, query)
    }

    /// <summary>构建不含秘密数据的绑定或查询帧。</summary>
    fn frame(&self, id: u64, method: &str) -> Vec<u8> {
        build_request_frame(id, method, &self.target, self.grant, "{}")
    }

    /// <summary>无论在哪个阶段释放连接，两个连接池与控制登记均应归零。</summary>
    fn assert_drained(&self) {
        let marks = self.control.resource_watermarks().unwrap();
        assert_eq!(marks.prebind_connections.in_use, 0);
        assert_eq!(marks.bound_connections.in_use, 0);
        assert_eq!(marks.control_registrations, 0);
        assert_eq!(marks.in_flight_bound_requests, 0);
    }
}

/// <summary>只检查普通响应，不接受关闭或需另行核验的读取动作。</summary>
fn reply(connection: &mut WireConnection) -> String {
    let WireDispatchAction::SendFrame(frame) = connection.dispatch().unwrap() else {
        panic!("应返回普通应答");
    };
    unwrap_frame_body(&frame).to_owned()
}

/// <summary>轮询方收到下一帧时须让出已有轮次。未轮到的尝试不消费编号，也不重置预算。</summary>
#[test]
fn rotation_polling_cannot_overtake_a_ready_grant() {
    let fixture = Fixture::new();
    let mut polling = fixture.bound();
    let (mut waiting, query) = fixture.another_reader();
    polling.receive(&fixture.frame(2, "GetSlot")).unwrap();
    waiting.receive(&query).unwrap();
    assert!(reply(&mut polling).contains("result"));
    polling.finish_write().unwrap();
    polling.receive(&fixture.frame(3, "GetSlot")).unwrap();
    for remaining in [1_900, 1_800] {
        fixture.clock.advance(100);
        assert!(matches!(polling.dispatch(), Err(NexusError::Busy)));
        assert_eq!(polling.phase(), WirePhase::Ready);
        assert_eq!(polling.remaining_ms(), Ok(remaining));
        assert_eq!(fixture.control.in_flight_bound_request_count(), 0);
    }
    assert!(reply(&mut waiting).contains("result"));
    assert_eq!(waiting.phase(), WirePhase::Writing);
    assert!(reply(&mut polling).starts_with(r#"{"id":"3","result""#));
    drop((waiting, polling));
    fixture.assert_drained();
}

/// <summary>断开时轮次随绑定释放。重连获得的新轮次排在其他已就绪授权之后。</summary>
#[test]
fn rotation_disconnect_releases_turn_and_reconnect_joins_tail() {
    let fixture = Fixture::new();
    let mut original = fixture.bound();
    let (mut waiting, query) = fixture.another_reader();
    original.receive(&fixture.frame(2, "GetSlot")).unwrap();
    waiting.receive(&query).unwrap();
    drop(original);
    let mut replacement = fixture.bound();
    replacement.receive(&fixture.frame(2, "GetSlot")).unwrap();
    assert!(matches!(replacement.dispatch(), Err(NexusError::Busy)));
    assert!(reply(&mut waiting).contains("result"));
    assert!(reply(&mut replacement).contains("result"));
    drop((waiting, replacement));
    fixture.assert_drained();
}

/// <summary>只有收齐的绑定帧参与轮转。处理超时仍由原派发器消耗编号并生成忙碌应答。</summary>
#[test]
fn rotation_counts_from_completion_and_serves_expired_head() {
    let fixture = Fixture::new();
    let mut partial = fixture.bound();
    let (mut first, query) = fixture.another_reader();
    let request = fixture.frame(2, "GetSlot");
    partial.receive(&request[..3]).unwrap();
    first.receive(&query).unwrap();
    fixture.clock.advance(1_000);
    partial.receive(&request[3..]).unwrap();
    fixture.clock.advance(1_000);
    assert!(matches!(partial.dispatch(), Err(NexusError::Busy)));
    assert_eq!(first.remaining_ms(), Ok(0));
    assert_eq!(reply(&mut first), r#"{"id":"2","error":{"code":"BUSY"}}"#);
    assert!(reply(&mut partial).contains("result"));
    first.finish_write().unwrap();
    first.receive(&query).unwrap();
    assert!(matches!(
        first.dispatch(),
        Ok(WireDispatchAction::CloseConnection)
    ));
}

/// <summary>排队写入到期后仍能查询同一写序号，宿主未登记该操作。</summary>
#[test]
fn rotation_timeout_leaves_write_sequence_unused() {
    let fixture = Fixture::new();
    let mut writer = fixture.bound();
    let (mut reader, query) = fixture.another_reader();
    reader.receive(&query).unwrap();
    let write = build_request_frame(
        2,
        "CreateSetting",
        &fixture.target,
        fixture.grant,
        r#"{"seq":"1","ifRev":"3","label":"Draft"}"#,
    );
    writer.receive(&write).unwrap();
    assert!(matches!(writer.dispatch(), Err(NexusError::Busy)));
    assert!(reply(&mut reader).contains("result"));
    fixture.clock.advance(2_000);
    assert_eq!(reply(&mut writer), r#"{"id":"2","error":{"code":"BUSY"}}"#);
    writer.finish_write().unwrap();
    let probe = build_request_frame(
        3,
        "GetOperation",
        &fixture.target,
        fixture.grant,
        r#"{"seq":"1"}"#,
    );
    writer.receive(&probe).unwrap();
    assert!(reply(&mut writer).contains(r#""status":"notSeen""#));
}

/// <summary>队首连接在空闲截止失效时，后继可派发，无须等待旧物理句柄关闭。</summary>
#[test]
fn rotation_idle_expiry_releases_turn_before_physical_cleanup() {
    let fixture = Fixture::new();
    let mut old = fixture.bound();
    fixture.clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS - 1);
    let (mut fresh, query) = fixture.another_reader();
    old.receive(&fixture.frame(2, "GetSlot")).unwrap();
    fresh.receive(&query).unwrap();
    assert!(matches!(fresh.dispatch(), Err(NexusError::Busy)));
    fixture.clock.advance(1);
    assert!(reply(&mut fresh).contains("result"));
    assert_eq!(fixture.control.bound_connection_count(), 1);
    assert_eq!(old.remaining_ms(), Err(NexusError::ConnectionClosed));
    drop((old, fresh));
    fixture.assert_drained();
}

/// <summary>四份授权连续二十轮改变到达次序，反序尝试派发，慢写不得占住下一轮次。</summary>
#[test]
fn rotation_follows_ready_order_across_twenty_rounds() {
    let fixture = Fixture::new();
    let mut readers = [41, 51, 61, 71].map(|seed| fixture.another_grant(seed));
    let mut order = [0, 1, 2, 3];
    for request_id in 2..=21 {
        order.rotate_left(1);
        if request_id % 5 == 0 {
            order.reverse();
        }
        for index in order {
            let (connection, grant) = &mut readers[index];
            let frame = build_request_frame(request_id, "GetSlot", &fixture.target, *grant, "{}");
            connection.receive(&frame).unwrap();
        }
        for (position, index) in order.into_iter().enumerate() {
            for &later in order[position + 1..].iter().rev() {
                assert!(matches!(readers[later].0.dispatch(), Err(NexusError::Busy)));
            }
            let body = reply(&mut readers[index].0);
            assert!(body.starts_with(&format!(r#"{{"id":"{request_id}","result""#)));
        }
        for (connection, _) in &mut readers {
            connection.finish_write().unwrap();
        }
    }
    drop(readers);
    fixture.assert_drained();
}

/// <summary>传输握手和已有低层接入共用四个预绑定名额，拒绝第五条时归还登记。</summary>
#[test]
fn handshake_pool_is_shared_with_direct_connections() {
    let fixture = Fixture::new();
    let direct = fixture.control.accept_connection().unwrap();
    let pending: Vec<_> = (0..3)
        .map(|_| fixture.control.accept_wire_connection().unwrap())
        .collect();
    assert!(matches!(
        fixture.control.accept_wire_connection(),
        Err(NexusError::ConnectionClosed)
    ));
    assert_eq!(
        fixture
            .control
            .resource_watermarks()
            .unwrap()
            .control_registrations,
        3
    );
    fixture.control.disconnect(direct);
    drop(fixture.handshake());
    drop(pending);
    fixture.assert_drained();
}

/// <summary>握手完成后独立计算绑定期限，重复完成不能延长窗口。</summary>
#[test]
fn handshake_and_binding_have_distinct_fixed_windows() {
    let fixture = Fixture::new();
    let mut connection = fixture.control.accept_wire_connection().unwrap();
    assert_eq!(connection.phase(), WirePhase::Handshake);
    assert_eq!(connection.receive(&[0]), Err(NexusError::Busy));
    fixture.clock.advance(1_999);
    assert_eq!(connection.remaining_ms(), Ok(1));
    connection.finish_handshake(fixture.peer).unwrap();
    assert_eq!(connection.remaining_ms(), Ok(2_000));
    fixture.clock.advance(1_999);
    assert_eq!(
        connection.finish_handshake(fixture.peer),
        Err(NexusError::Busy)
    );
    assert_eq!(connection.remaining_ms(), Ok(1));
    let bind = fixture.frame(1, "BindTarget");
    connection.receive(&bind).unwrap();
    assert!(reply(&mut connection).contains("result"));
    assert_eq!(connection.remaining_ms(), Ok(2_000));
    drop(connection);
    fixture.assert_drained();
}

/// <summary>握手到点或时钟区间跨过期限均不进入预绑定读取。</summary>
#[test]
fn handshake_rejects_inclusive_and_uncertain_expiry() {
    for earliest in [11_999, 12_000] {
        let fixture = Fixture::new();
        let mut connection = fixture.control.accept_wire_connection().unwrap();
        fixture.clock.set_interval(earliest, 12_000).unwrap();
        assert_eq!(
            connection.finish_handshake(fixture.peer),
            Err(NexusError::ConnectionClosed)
        );
        assert_eq!(connection.phase(), WirePhase::Closed);
        drop(connection);
        fixture.assert_drained();
    }
}

/// <summary>不同控制代际的对端不能接入，原代际仍可建立连接。</summary>
#[test]
fn handshake_rejects_foreign_epoch_without_affecting_owner() {
    let fixture = Fixture::new();
    let foreign = Fixture::new();
    let mut connection = fixture.control.accept_wire_connection().unwrap();
    assert_eq!(
        connection.finish_handshake(foreign.peer),
        Err(NexusError::Forbidden)
    );
    assert_eq!(connection.phase(), WirePhase::Closed);
    drop(connection);
    drop(fixture.bound());
    fixture.assert_drained();
}

/// <summary>首帧必须是绑定，完整但不合规的请求也不会留下连接。</summary>
#[test]
fn binding_rejects_non_bind_and_malformed_first_frames() {
    let fixture = Fixture::new();
    for frame in [
        fixture.frame(1, "GetSlot"),
        encode_frame_bytes(b"{").unwrap(),
    ] {
        let mut connection = fixture.handshake();
        connection.receive(&frame).unwrap();
        assert!(matches!(
            connection.dispatch(),
            Ok(WireDispatchAction::CloseConnection)
        ));
        assert_eq!(connection.phase(), WirePhase::Closed);
        drop(connection);
        fixture.assert_drained();
    }
}

/// <summary>逐字节输入时，在最后一个字节到达前不能派发。</summary>
#[test]
fn framing_bytewise_prefix_and_body_require_complete_request() {
    let fixture = Fixture::new();
    let mut connection = fixture.handshake();
    for byte in fixture.frame(1, "BindTarget") {
        assert!(matches!(connection.dispatch(), Err(NexusError::Busy)));
        assert_eq!(connection.receive(&[byte]), Ok(1));
    }
    assert_eq!(connection.phase(), WirePhase::Ready);
    assert!(reply(&mut connection).contains("result"));
    assert!(matches!(connection.dispatch(), Err(NexusError::Busy)));
}

/// <summary>合包只取第一帧，当前应答未完成时不消费后继帧。</summary>
#[test]
fn framing_coalesced_requests_wait_for_previous_write() {
    let fixture = Fixture::new();
    let mut connection = fixture.handshake();
    let bind = fixture.frame(1, "BindTarget");
    let next = fixture.frame(2, "GetSlot");
    let stream = [bind.as_slice(), &next].concat();
    assert_eq!(connection.receive(&stream), Ok(bind.len()));
    assert_eq!(connection.receive(&next), Err(NexusError::Busy));
    assert!(reply(&mut connection).contains("result"));
    assert_eq!(connection.receive(&next), Err(NexusError::Busy));
    connection.finish_write().unwrap();
    assert_eq!(connection.receive(&stream[bind.len()..]), Ok(next.len()));
    assert!(reply(&mut connection).starts_with(r#"{"id":"2","result""#));
}

/// <summary>非法长度在第四个字节到达时立即封闭，不等待正文。</summary>
#[test]
fn framing_invalid_prefix_closes_at_fourth_byte() {
    let fixture = Fixture::new();
    for length in [0, MAX_FRAME_BODY_BYTES as u32 + 1, u32::MAX] {
        let mut connection = fixture.handshake();
        let prefix = length.to_be_bytes();
        assert_eq!(connection.receive(&prefix[..3]), Ok(3));
        assert_eq!(
            connection.receive(&prefix[3..]),
            Err(NexusError::ConnectionClosed)
        );
        assert_eq!(connection.receive(&[0]), Err(NexusError::ConnectionClosed));
        drop(connection);
        fixture.assert_drained();
    }
}

/// <summary>最大合法长度可以完整接收，后续损坏的帧头不影响本帧的解析顺序。</summary>
#[test]
fn framing_maximum_body_stays_within_one_frame() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    let mut frame = encode_frame_bytes(&[b' '; MAX_FRAME_BODY_BYTES]).unwrap();
    let length = frame.len();
    frame.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(connection.receive(&frame), Ok(length));
    assert_eq!(connection.phase(), WirePhase::Ready);
    assert!(matches!(
        connection.dispatch(),
        Ok(WireDispatchAction::CloseConnection)
    ));
}

/// <summary>绑定后无数据时遵守空闲时限。收到首个片段才进入读帧窗口。</summary>
#[test]
fn framing_empty_poll_never_renews_idle_or_read_deadline() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    fixture.clock.advance(4_000);
    assert_eq!(connection.receive(&[]), Ok(0));
    assert_eq!(connection.remaining_ms(), Ok(26_000));
    assert_eq!(connection.receive(&[0]), Ok(1));
    fixture.clock.advance(800);
    assert_eq!(connection.receive(&[]), Ok(0));
    assert_eq!(connection.remaining_ms(), Ok(1_200));
}

/// <summary>每个片段及时到达也不能延长首个字节建立的整帧期限。</summary>
#[test]
fn deadline_partial_progress_does_not_restart_read_timeout() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    let frame = fixture.frame(2, "GetSlot");
    connection.receive(&frame[..1]).unwrap();
    fixture.clock.advance(1_000);
    connection.receive(&frame[1..4]).unwrap();
    fixture.clock.advance(999);
    connection.receive(&frame[4..5]).unwrap();
    assert_eq!(connection.remaining_ms(), Ok(1));
    fixture.clock.advance(1);
    assert_eq!(
        connection.receive(&frame[5..]),
        Err(NexusError::ConnectionClosed)
    );
    assert_eq!(connection.phase(), WirePhase::Closed);
}

/// <summary>收齐请求后等待调度的时间计入处理预算，忙碌应答仍消费请求编号。</summary>
#[test]
fn deadline_ready_wait_is_charged_before_dispatch() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    let frame = fixture.frame(2, "GetSlot");
    connection.receive(&frame).unwrap();
    fixture.clock.advance(2_000);
    assert_eq!(connection.remaining_ms(), Ok(0));
    assert_eq!(
        reply(&mut connection),
        r#"{"id":"2","error":{"code":"BUSY"}}"#
    );
    connection.finish_write().unwrap();
    connection.receive(&frame).unwrap();
    assert!(matches!(
        connection.dispatch(),
        Ok(WireDispatchAction::CloseConnection)
    ));
}

/// <summary>写回的每次短写按同一截止计算，完成事件恰好到点也只允许关闭。</summary>
#[test]
fn deadline_write_completion_is_strict_and_single_use() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    connection.receive(&fixture.frame(2, "GetSlot")).unwrap();
    assert!(reply(&mut connection).contains("result"));
    fixture.clock.advance(1_500);
    assert_eq!(connection.remaining_ms(), Ok(500));
    fixture.clock.set_interval(11_999, 12_000).unwrap();
    assert_eq!(connection.finish_write(), Err(NexusError::ConnectionClosed));
    assert_eq!(connection.finish_write(), Err(NexusError::ConnectionClosed));
    drop(connection);
    fixture.assert_drained();
}

/// <summary>同一批到达的后继帧已有首字节，上一帧写回期间的耗时不得被抹去。</summary>
#[test]
fn deadline_coalesced_tail_keeps_original_arrival_time() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    let first = fixture.frame(2, "GetSlot");
    let next = fixture.frame(3, "GetSlot");
    let stream = [first.as_slice(), &next[..2]].concat();
    assert_eq!(connection.receive(&stream), Ok(first.len()));
    assert!(reply(&mut connection).contains("result"));
    fixture.clock.advance(1_800);
    connection.finish_write().unwrap();
    assert_eq!(connection.remaining_ms(), Ok(200));
    assert_eq!(connection.receive(&next[..2]), Ok(2));
    fixture.clock.advance(200);
    assert_eq!(
        connection.receive(&next[2..]),
        Err(NexusError::ConnectionClosed)
    );
    drop(connection);
    let mut fresh = fixture.bound();
    assert_eq!(fresh.receive(&stream), Ok(first.len()));
    fixture.clock.advance(1_000);
    assert!(reply(&mut fresh).contains("result"));
    fixture.clock.advance(1_000);
    assert_eq!(fresh.finish_write(), Err(NexusError::ConnectionClosed));
    assert_eq!(fresh.phase(), WirePhase::Closed);
}

/// <summary>空闲与绝对期限先于整帧期限到达时，读取与写回均按较早者封闭。</summary>
#[test]
fn deadline_connection_limits_cap_read_and_write() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    fixture.clock.advance(29_900);
    let request = fixture.frame(2, "GetSlot");
    connection.receive(&request[..3]).unwrap();
    assert_eq!(connection.remaining_ms(), Ok(100));
    connection.receive(&request[3..]).unwrap();
    assert!(reply(&mut connection).contains("result"));
    connection.finish_write().unwrap();
    fixture.clock.advance(29_900);
    connection.receive(&fixture.frame(3, "GetSlot")).unwrap();
    assert!(reply(&mut connection).contains("result"));
    assert_eq!(connection.remaining_ms(), Ok(200));
    fixture.clock.advance(200);
    assert_eq!(connection.finish_write(), Err(NexusError::ConnectionClosed));
}

/// <summary>绑定或查询后合包，覆盖五种余段长度及两个截止时刻。完整余帧仅受处理预算约束。</summary>
#[test]
fn coalesced_tail_distinguishes_read_and_processing_cutoffs() {
    for binding in [false, true] {
        let fixture = Fixture::new();
        let first = if binding {
            fixture.frame(1, "BindTarget")
        } else {
            fixture.frame(2, "GetSlot")
        };
        let next_id = if binding { 2 } else { 3 };
        let next = fixture.frame(next_id, "GetSlot");
        for length in [1, 3, 4, next.len() - 1, next.len()] {
            for elapsed in [1_999, 2_000] {
                let mut connection = if binding {
                    fixture.handshake()
                } else {
                    fixture.bound()
                };
                let bytes = [first.as_slice(), &next[..length]].concat();
                assert_eq!(connection.receive(&bytes), Ok(first.len()));
                fixture.clock.advance(1_000);
                assert!(reply(&mut connection).contains("result"));
                fixture.clock.advance(elapsed - 1_000);
                let result = connection.finish_write();
                if length < next.len() && elapsed == 2_000 {
                    assert_eq!(result, Err(NexusError::ConnectionClosed));
                    assert_eq!(connection.phase(), WirePhase::Closed);
                    continue;
                }
                assert_eq!(
                    result,
                    Ok(()),
                    "绑定={binding}, 长度={length}, 已过={elapsed}"
                );
                assert_eq!(connection.receive(&[]), Ok(0));
                assert_eq!(connection.remaining_ms(), Ok(2_000 - elapsed));
                assert_eq!(connection.receive(&next[..length]), Ok(length));
                if length < next.len() {
                    assert_eq!(connection.phase(), WirePhase::Reading);
                    assert_eq!(connection.receive(&next[length..]), Ok(next.len() - length));
                    assert_eq!(connection.remaining_ms(), Ok(2_000));
                } else {
                    assert_eq!(connection.remaining_ms(), Ok(2_000 - elapsed));
                }
                let body = reply(&mut connection);
                if elapsed == 2_000 {
                    assert_eq!(
                        body,
                        format!(r#"{{"id":"{next_id}","error":{{"code":"BUSY"}}}}"#)
                    );
                } else {
                    assert!(body.contains("result"));
                }
                connection.finish_write().unwrap();
            }
        }
        fixture.assert_drained();
    }
}

/// <summary>合并交回的半帧和新字节以补齐时刻开始处理，同批新余帧也用该时刻。</summary>
#[test]
fn coalesced_tail_completed_with_new_bytes_starts_processing_at_completion() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    let first = fixture.frame(2, "GetSlot");
    let second = fixture.frame(3, "GetSlot");
    let third = fixture.frame(4, "GetSlot");
    let initial = [first.as_slice(), &second[..3]].concat();
    assert_eq!(connection.receive(&initial), Ok(first.len()));
    assert!(reply(&mut connection).contains("result"));
    fixture.clock.advance(1_999);
    connection.finish_write().unwrap();
    assert_eq!(connection.remaining_ms(), Ok(1));

    let combined = [second.as_slice(), third.as_slice()].concat();
    assert_eq!(connection.receive(&combined), Ok(second.len()));
    assert_eq!(connection.remaining_ms(), Ok(2_000));
    fixture.clock.advance(1_999);
    assert!(reply(&mut connection).starts_with(r#"{"id":"3","result""#));
    connection.finish_write().unwrap();
    assert_eq!(connection.receive(&third), Ok(third.len()));
    assert_eq!(connection.remaining_ms(), Ok(1));
    fixture.clock.advance(1);
    assert_eq!(
        reply(&mut connection),
        r#"{"id":"4","error":{"code":"BUSY"}}"#
    );
    connection.finish_write().unwrap();
    drop(connection);
    fixture.assert_drained();
}

/// <summary>同次到达的多条完整帧共用原时间，前一条应答写回成功后才可依次处理。</summary>
#[test]
fn coalesced_tail_keeps_original_time_across_multiple_writes() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    let first = fixture.frame(2, "GetSlot");
    let second = fixture.frame(3, "GetSlot");
    let third = fixture.frame(4, "GetSlot");
    let bytes = [first.as_slice(), &second, &third].concat();
    assert_eq!(connection.receive(&bytes), Ok(first.len()));
    assert!(reply(&mut connection).contains("result"));
    fixture.clock.advance(1_200);
    connection.finish_write().unwrap();
    assert_eq!(connection.receive(&bytes[first.len()..]), Ok(second.len()));
    assert_eq!(connection.remaining_ms(), Ok(800));
    assert!(reply(&mut connection).contains("result"));
    fixture.clock.advance(1_200);
    connection.finish_write().unwrap();
    assert_eq!(connection.remaining_ms(), Ok(0));
    assert_eq!(connection.receive(&third), Ok(third.len()));
    assert_eq!(
        reply(&mut connection),
        r#"{"id":"4","error":{"code":"BUSY"}}"#
    );
    connection.finish_write().unwrap();
    connection.receive(&fixture.frame(5, "GetSlot")).unwrap();
    assert!(reply(&mut connection).contains("result"));
}

/// <summary>传输交回已知完整的余帧时，截短或更改长度均不能继续派发。</summary>
#[test]
fn coalesced_tail_requires_complete_handoff() {
    let fixture = Fixture::new();
    let first = fixture.frame(2, "GetSlot");
    let next = fixture.frame(3, "GetSlot");
    let bytes = [first.as_slice(), &next].concat();
    let shorter = encode_frame_bytes(b"{}").unwrap();
    for fragment in [&next[..3], &next[..next.len() - 1], &shorter] {
        let mut connection = fixture.bound();
        assert_eq!(connection.receive(&bytes), Ok(first.len()));
        assert!(reply(&mut connection).contains("result"));
        connection.finish_write().unwrap();
        assert_eq!(
            connection.receive(fragment),
            Err(NexusError::ConnectionClosed)
        );
        assert_eq!(connection.phase(), WirePhase::Closed);
    }
    fixture.assert_drained();
}

/// <summary>无效余帧前缀只在交回时拒绝，前一帧的应答照常完成。</summary>
#[test]
fn coalesced_tail_invalid_length_does_not_interrupt_current_response() {
    let fixture = Fixture::new();
    let first = fixture.frame(2, "GetSlot");
    for length in [0, MAX_FRAME_BODY_BYTES as u32 + 1] {
        let mut connection = fixture.bound();
        let prefix = length.to_be_bytes();
        let bytes = [first.as_slice(), &prefix].concat();
        assert_eq!(connection.receive(&bytes), Ok(first.len()));
        assert!(reply(&mut connection).contains("result"));
        connection.finish_write().unwrap();
        assert_eq!(
            connection.receive(&prefix),
            Err(NexusError::ConnectionClosed)
        );
        assert_eq!(connection.phase(), WirePhase::Closed);
    }
    fixture.assert_drained();
}

/// <summary>时钟失信导致永久关闭。控制期锁存失信，释放所有传输登记后仍不能重接。</summary>
#[test]
fn lifecycle_clock_fault_closes_and_latches() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    fixture.clock.set_faulted(true);
    assert_eq!(connection.receive(&[0]), Err(NexusError::ClockFault));
    assert_eq!(
        fixture.control.lifecycle_state(),
        RuntimeLifecycleState::Draining
    );
    fixture.clock.set_faulted(false);
    assert_eq!(connection.remaining_ms(), Err(NexusError::ConnectionClosed));
    drop(connection);
    assert!(matches!(
        fixture.control.accept_wire_connection(),
        Err(NexusError::ClockFault)
    ));
    fixture.assert_drained();
    fixture
        .control
        .stop(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(
        fixture.control.lifecycle_state(),
        RuntimeLifecycleState::Stopped
    );
}

/// <summary>显式时钟失信与取样失信使用同一非阻塞退场入口。</summary>
#[test]
fn explicit_clock_fault_starts_control_drain() {
    let fixture = Fixture::new();

    fixture.control.latch_clock_fault();

    assert!(fixture.control.is_clock_faulted());
    assert_eq!(
        fixture.control.lifecycle_state(),
        RuntimeLifecycleState::Draining
    );
    assert!(matches!(
        fixture.control.accept_wire_connection(),
        Err(NexusError::ClockFault)
    ));
    fixture
        .control
        .stop(ShutdownDeadline::from_millis(500))
        .unwrap();
    assert_eq!(
        fixture.control.lifecycle_state(),
        RuntimeLifecycleState::Stopped
    );
}

/// <summary>逻辑回收后保留物理名额。旧连接的迟到关闭不能断开新连接。</summary>
#[test]
fn lifecycle_reaped_owner_holds_capacity_until_drop() {
    let fixture = Fixture::new();
    let mut old = fixture.bound();
    fixture.clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS);
    assert_eq!(fixture.control.reap_expired_connections(), Ok((0, 1)));
    assert_eq!(
        fixture
            .control
            .resource_watermarks()
            .unwrap()
            .bound_connections
            .in_use,
        1
    );
    let mut fresh = fixture.bound();
    assert_eq!(old.remaining_ms(), Err(NexusError::ConnectionClosed));
    drop(old);
    assert_eq!(
        fixture
            .control
            .resource_watermarks()
            .unwrap()
            .bound_connections
            .in_use,
        1
    );
    fresh.receive(&fixture.frame(2, "GetSlot")).unwrap();
    assert!(reply(&mut fresh).contains("result"));
    drop(fresh);
    fixture.assert_drained();
}

/// <summary>同一授权已有绑定时仅向新连接交接忙碌应答，不能影响原连接。</summary>
#[test]
fn lifecycle_busy_bind_closes_only_new_connection() {
    let fixture = Fixture::new();
    let mut original = fixture.bound();
    let mut duplicate = fixture.handshake();
    duplicate.receive(&fixture.frame(1, "BindTarget")).unwrap();
    let WireDispatchAction::SendFrameAndClose(frame) = duplicate.dispatch().unwrap() else {
        panic!("重复绑定应收到忙碌应答后关闭");
    };
    assert_eq!(
        unwrap_frame_body(&frame),
        r#"{"id":"1","error":{"code":"BUSY"}}"#
    );
    duplicate.finish_write().unwrap();
    assert_eq!(duplicate.phase(), WirePhase::Closed);
    drop(duplicate);
    original.receive(&fixture.frame(2, "GetSlot")).unwrap();
    assert!(reply(&mut original).contains("result"));
    drop(original);
    fixture.assert_drained();
}

/// <summary>耗尽编号的最终应答也有完整写回窗口，之后不再接受任何请求。</summary>
#[test]
fn lifecycle_terminal_response_has_bounded_write_before_close() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    connection
        .receive(&fixture.frame(u64::MAX, "GetSlot"))
        .unwrap();
    assert!(matches!(
        connection.dispatch(),
        Ok(WireDispatchAction::SendFrameAndClose(_))
    ));
    assert_eq!(connection.remaining_ms(), Ok(2_000));
    assert_eq!(connection.phase(), WirePhase::Writing);
    connection.finish_write().unwrap();
    assert_eq!(connection.phase(), WirePhase::Closed);
    assert_eq!(connection.receive(&[0]), Err(NexusError::ConnectionClosed));
    drop(connection);
    fixture.assert_drained();
}

/// <summary>首帧耗尽编号也须转入已绑定池；逻辑关闭后仍由传输持有名额。</summary>
#[test]
fn lifecycle_terminal_bind_transfers_lease_until_transport_drop() {
    let fixture = Fixture::new();
    let mut connection = fixture.handshake();
    connection
        .receive(&fixture.frame(u64::MAX, "BindTarget"))
        .unwrap();
    let WireDispatchAction::SendFrameAndClose(frame) = connection.dispatch().unwrap() else {
        panic!("应先交接绑定成功应答");
    };
    assert_eq!(
        unwrap_frame_body(&frame),
        r#"{"id":"18446744073709551615","result":{}}"#
    );
    let marks = fixture.control.resource_watermarks().unwrap();
    assert_eq!(marks.prebind_connections.in_use, 0);
    assert_eq!(marks.bound_connections.in_use, 1);
    assert_eq!(fixture.control.bound_connection_count(), 1);

    let mut duplicate = fixture.handshake();
    duplicate.receive(&fixture.frame(1, "BindTarget")).unwrap();
    let WireDispatchAction::SendFrameAndClose(body) = duplicate.dispatch().unwrap() else {
        panic!("末次应答写回期间原绑定仍独占授权");
    };
    assert_eq!(
        unwrap_frame_body(&body),
        r#"{"id":"1","error":{"code":"BUSY"}}"#
    );
    duplicate.finish_write().unwrap();
    drop(duplicate);

    connection.finish_write().unwrap();
    assert_eq!(connection.phase(), WirePhase::Closed);
    assert_eq!(fixture.control.bound_connection_count(), 0);
    let marks = fixture.control.resource_watermarks().unwrap();
    assert_eq!(marks.bound_connections.in_use, 1);
    assert_eq!(marks.control_registrations, 1);
    drop(connection);
    fixture.assert_drained();
    drop(fixture.bound());
    fixture.assert_drained();
}

/// <summary>末次请求正常受理时刷新空闲截止，写回仍受原绝对截止约束。</summary>
#[test]
fn lifecycle_terminal_reply_honors_refreshed_idle_and_absolute_deadlines() {
    for absolute_limited in [false, true] {
        let fixture = Fixture::new();
        let mut connection = fixture.bound();
        if absolute_limited {
            for id in [2, 3] {
                fixture.clock.advance(29_900);
                connection.receive(&fixture.frame(id, "GetSlot")).unwrap();
                assert!(reply(&mut connection).contains("result"));
                connection.finish_write().unwrap();
            }
            fixture.clock.advance(199);
        } else {
            fixture.clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS - 1);
        }
        connection
            .receive(&fixture.frame(u64::MAX, "GetSlot"))
            .unwrap();
        assert!(matches!(
            connection.dispatch(),
            Ok(WireDispatchAction::SendFrameAndClose(_))
        ));
        if absolute_limited {
            assert_eq!(connection.remaining_ms(), Ok(1));
            fixture.clock.advance(1);
            assert_eq!(connection.finish_write(), Err(NexusError::ConnectionClosed));
        } else {
            assert_eq!(connection.remaining_ms(), Ok(2_000));
            fixture.clock.advance(1_999);
            connection.finish_write().unwrap();
        }
        assert_eq!(connection.phase(), WirePhase::Closed);
        drop(connection);
        fixture.assert_drained();
    }
}

/// <summary>处理超时的末次请求可写回忙碌，但不刷新空闲截止。</summary>
#[test]
fn lifecycle_terminal_busy_does_not_refresh_idle_deadline() {
    let fixture = Fixture::new();
    let mut connection = fixture.bound();
    fixture.clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS - 2_001);
    connection
        .receive(&fixture.frame(u64::MAX, "GetSlot"))
        .unwrap();
    fixture.clock.advance(2_000);
    let WireDispatchAction::SendFrameAndClose(frame) = connection.dispatch().unwrap() else {
        panic!("应先交接末次忙碌应答");
    };
    assert_eq!(
        unwrap_frame_body(&frame),
        r#"{"id":"18446744073709551615","error":{"code":"BUSY"}}"#
    );
    assert_eq!(connection.remaining_ms(), Ok(1));
    fixture.clock.advance(1);
    assert_eq!(connection.finish_write(), Err(NexusError::ConnectionClosed));
    drop(connection);
    fixture.assert_drained();
}

/// <summary>末次取钥仍在发送时核权，专用缓冲清理完成后才关闭绑定。</summary>
#[test]
fn lifecycle_terminal_key_reply_holds_binding_through_handoff_and_cleanup() {
    let session = ReadSession::new();
    session.control.disconnect(session.conn);
    let mut connection = session.control.accept_wire_connection().unwrap();
    connection.finish_handshake(session.peer).unwrap();
    let bind = build_request_frame(1, "BindTarget", &session.target, session.grant, "{}");
    connection.receive(&bind).unwrap();
    assert_eq!(reply(&mut connection), r#"{"id":"1","result":{}}"#);
    connection.finish_write().unwrap();

    session.clock.advance(CONTROL_BOUND_IDLE_TIMEOUT_MS - 1);
    connection.receive(&session.read_frame(u64::MAX)).unwrap();
    let WireDispatchAction::PreparedGetKey {
        request_id,
        target,
        mut prepared,
        close_after_send: true,
    } = connection.dispatch().unwrap()
    else {
        panic!("末次取钥仍需通过发送复核");
    };
    assert_eq!(connection.remaining_ms(), Ok(2_000));
    session.clock.advance(1);
    let mut out = SecretWireFrameBuffer::new();
    session
        .control
        .handoff_get_key_wire_frame(request_id, &target, &mut prepared, &mut out)
        .unwrap();
    let body = unwrap_frame_body(out.as_bytes());
    assert!(body.starts_with(r#"{"id":"18446744073709551615","result":{"credentialRev":"1","#));
    assert!(extract_json_string_field(body, "apiKey").as_bytes() == b"synthetic-wire-read");
    assert_eq!(session.control.bound_connection_count(), 1);
    out.clear();
    drop(prepared);
    connection.finish_write().unwrap();
    assert_eq!(connection.phase(), WirePhase::Closed);
    assert_eq!(session.control.bound_connection_count(), 0);
    let marks = session.control.resource_watermarks().unwrap();
    assert_eq!(marks.bound_connections.in_use, 1);
    drop(connection);
    let marks = session.control.resource_watermarks().unwrap();
    assert_eq!(marks.bound_connections.in_use, 0);
    assert_eq!(marks.control_registrations, 0);
}

/// <summary>仅在已记录读取决定之后的持久审计回调中展开。</summary>
struct UnwindingReadAuditSink;

impl keynexus_host::HostAuditSink for UnwindingReadAuditSink {
    /// <summary>允许走到实际的持久审计回调。</summary>
    fn is_durable(&self) -> bool {
        true
    }

    /// <summary>模拟已准许返回的审计回调异常退出。</summary>
    fn record(&self, event: &keynexus_types::HostAuditEvent) -> Result<(), NexusError> {
        assert_eq!(
            event.action,
            keynexus_types::HostAuditAction::GetKeyPermittedReturn
        );
        panic!("合成读取审计回调展开");
    }
}

/// <summary>捕获展开不复活连接或批准；旧物理名额继续留给原传输持有者。</summary>
#[test]
fn lifecycle_dispatch_unwind_closes_only_the_logical_connection() {
    let session = ReadSession::new();
    session.control.disconnect(session.conn);
    let bind_wire = || {
        let mut connection = session.control.accept_wire_connection().unwrap();
        connection.finish_handshake(session.peer).unwrap();
        let bind = build_request_frame(1, "BindTarget", &session.target, session.grant, "{}");
        connection.receive(&bind).unwrap();
        assert_eq!(reply(&mut connection), r#"{"id":"1","result":{}}"#);
        connection.finish_write().unwrap();
        connection
    };
    let mut old = bind_wire();
    let read = session.read_frame(2);
    session.runtime.set_require_durable_audit_for_get_key(true);
    session
        .runtime
        .set_host_audit_sink(Some(Arc::new(UnwindingReadAuditSink)))
        .unwrap();
    old.receive(&read).unwrap();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(old.dispatch())))
        .expect_err("应观察到原审计回调展开");
    assert_eq!(unwind.downcast_ref::<&str>(), Some(&"合成读取审计回调展开"));
    assert_eq!(old.phase(), WirePhase::Closed);
    assert_eq!(session.control.bound_connection_count(), 0);
    let held = session.control.resource_watermarks().unwrap();
    assert_eq!(held.bound_connections.in_use, 1);
    assert_eq!(held.in_flight_bound_requests, 0);
    assert_eq!(held.external_key_reads.in_use, 0);
    assert_eq!(held.control_registrations, 1);
    assert_eq!(session.runtime.active_registrations(), 1);

    session.runtime.set_require_durable_audit_for_get_key(false);
    session.runtime.set_host_audit_sink(None).unwrap();
    let mut replacement = bind_wire();
    assert_eq!(old.receive(&read), Err(NexusError::ConnectionClosed));
    drop(old);
    assert_eq!(session.control.bound_connection_count(), 1);
    assert_eq!(session.control.active_registrations(), 1);
    assert_eq!(session.runtime.active_registrations(), 1);
    replacement.receive(&read).unwrap();
    assert!(reply(&mut replacement).contains(r#""code":"FORBIDDEN""#));
    replacement.finish_write().unwrap();
    replacement.receive(&session.read_frame(3)).unwrap();
    assert!(matches!(
        replacement.dispatch(),
        Ok(WireDispatchAction::PreparedGetKey { .. })
    ));
    drop(replacement);
    session
        .runtime
        .stop(ShutdownDeadline::from_millis(500))
        .unwrap();
}

/// <summary>停止等待握手、半帧、待派发及写入的持有者，释放后允许重试排空。</summary>
#[test]
fn lifecycle_stop_waits_for_transport_cleanup_at_each_stage() {
    for phase in [
        WirePhase::Handshake,
        WirePhase::Reading,
        WirePhase::Ready,
        WirePhase::Writing,
    ] {
        let fixture = Fixture::new();
        let mut connection = fixture.control.accept_wire_connection().unwrap();
        if phase != WirePhase::Handshake {
            connection.finish_handshake(fixture.peer).unwrap();
            let bind = fixture.frame(1, "BindTarget");
            if phase == WirePhase::Reading {
                connection.receive(&bind[..1]).unwrap();
            } else {
                connection.receive(&bind).unwrap();
            }
            if phase == WirePhase::Writing {
                assert!(reply(&mut connection).contains("result"));
            }
        }
        assert_eq!(connection.phase(), phase);
        assert_eq!(
            fixture.host.stop(ShutdownDeadline::from_millis(1)),
            Err(NexusError::ShutdownTimeout)
        );
        assert_eq!(connection.remaining_ms(), Err(NexusError::Unavailable));
        assert_eq!(connection.phase(), WirePhase::Closed);
        drop(connection);
        fixture
            .host
            .stop(ShutdownDeadline::from_millis(500))
            .unwrap();
        fixture.assert_drained();
    }
}

/// <summary>手工构造不连续帧核对接收端容错。已越过的编号不得补发，新连接重新从一绑定。</summary>
#[test]
fn lifecycle_skipped_request_ids_cannot_be_backfilled_or_replayed() {
    for invalid in [2, 7] {
        let fixture = Fixture::new();
        let mut connection = fixture.bound();
        connection.receive(&fixture.frame(7, "GetSlot")).unwrap();
        let response = reply(&mut connection);
        assert!(response.contains(r#""id":"7""#));
        assert!(response.contains("result"));
        connection.finish_write().unwrap();
        connection
            .receive(&fixture.frame(invalid, "GetSlot"))
            .unwrap();
        assert!(matches!(
            connection.dispatch(),
            Ok(WireDispatchAction::CloseConnection)
        ));
        assert_eq!(connection.phase(), WirePhase::Closed);
        drop(connection);
        fixture.assert_drained();

        let mut fresh = fixture.bound();
        fresh.receive(&fixture.frame(2, "GetSlot")).unwrap();
        assert!(reply(&mut fresh).contains(r#""id":"2""#));
        fresh.finish_write().unwrap();
        drop(fresh);
        fixture.assert_drained();
    }
}

/// <summary>模拟已断开的请求仍在清理，两个运行期的登记都要计费到最后一个持有者退出。</summary>
fn saturate_registrations(fixture: &Fixture) -> Vec<keynexus_host::BoundRequestGuard> {
    use keynexus_types::limits::MAX_CONTROL_REGISTRATIONS;

    let control = &fixture.control;
    let (grant, peer, _) = approve_full_grant(
        control,
        &fixture.target.profile_id,
        fixture.target.slot_id,
        41,
        42,
        43,
        false,
    );
    let mut held = Vec::new();
    for _ in control.active_registrations()..MAX_CONTROL_REGISTRATIONS {
        let id = control.accept_connection().unwrap();
        control
            .bind_target(id, Some(peer), fixture.target.clone(), grant)
            .unwrap();
        held.push(
            control
                .begin_bound_request(id, fixture.target.clone(), grant, None)
                .unwrap(),
        );
        control.disconnect(id);
    }
    assert_eq!(control.active_registrations(), MAX_CONTROL_REGISTRATIONS);
    held
}

/// <summary>登记满额时也必须消耗已答复的编号。重放无论发生在满载期还是恢复后都应关连。</summary>
#[test]
fn lifecycle_registration_busy_consumes_id_without_extending_idle() {
    for (release, next) in [(true, 2), (false, 2), (true, 3)] {
        let fixture = Fixture::new();
        let mut connection = fixture.bound();
        let mut held = saturate_registrations(&fixture);
        fixture.clock.advance(1_000);
        connection.receive(&fixture.frame(2, "GetSlot")).unwrap();
        assert_eq!(
            reply(&mut connection),
            r#"{"id":"2","error":{"code":"BUSY"}}"#
        );
        connection.finish_write().unwrap();
        assert_eq!(
            connection.remaining_ms(),
            Ok(CONTROL_BOUND_IDLE_TIMEOUT_MS - 1_000)
        );
        if release {
            held.clear();
        }
        connection.receive(&fixture.frame(next, "GetSlot")).unwrap();
        if next == 2 {
            assert!(matches!(
                connection.dispatch(),
                Ok(WireDispatchAction::CloseConnection)
            ));
            assert_eq!(connection.phase(), WirePhase::Closed);
        } else {
            assert!(reply(&mut connection).contains("result"));
            connection.finish_write().unwrap();
        }
        drop(held);
        drop(connection);
        fixture.assert_drained();
    }
}

/// <summary>直接派发在满载时仍先核对对端，末次忙碌应答随即释放逻辑绑定。</summary>
#[test]
fn lifecycle_direct_registration_busy_checks_peer_and_terminal_id() {
    let fixture = Fixture::new();
    let control = &fixture.control;
    let id = control.accept_connection().unwrap();
    control
        .bind_target(
            id,
            Some(fixture.peer),
            fixture.target.clone(),
            fixture.grant,
        )
        .unwrap();
    let held = saturate_registrations(&fixture);
    let other = VerifiedPeerIdentity {
        client_leaf_sha256: CertFingerprint::from_bytes([77; 32]),
        ..fixture.peer
    };
    let WireDispatchAction::SendFrame(denied) =
        control.dispatch_wire_frame(id, Some(other), &fixture.frame(1, "GetSlot"))
    else {
        panic!("应优先拒绝错配的对端");
    };
    assert_eq!(
        unwrap_frame_body(&denied),
        r#"{"id":"1","error":{"code":"FORBIDDEN"}}"#
    );
    let WireDispatchAction::SendFrameAndClose(last) =
        control.dispatch_wire_frame(id, Some(fixture.peer), &fixture.frame(u64::MAX, "GetSlot"))
    else {
        panic!("末次忙碌应答后应关闭连接");
    };
    assert_eq!(
        unwrap_frame_body(&last),
        r#"{"id":"18446744073709551615","error":{"code":"BUSY"}}"#
    );
    drop(held);
    fixture.assert_drained();
}
