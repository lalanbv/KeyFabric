//! <summary>单条控制连接的无 I/O 收发状态。传输负责实际监听、身份核验、读写与物理关闭。</summary>

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;

use keynexus_core::{ClockSample, PoolLease, Registration};
use keynexus_types::limits::{
    CONTROL_FRAME_READ_TIMEOUT_MS, CONTROL_FRAME_WRITE_TIMEOUT_MS, CONTROL_HANDSHAKE_TIMEOUT_MS,
    CONTROL_PROCESSING_TIMEOUT_MS,
};
use keynexus_types::{NexusError, VerifiedPeerIdentity};

use super::{
    ControlRuntime, FrameReadAccumulator, MAX_WIRE_FRAME_BYTES, WireDispatchAction, WireReceipt,
    decode_frame_length,
};

/// <summary>传输事件循环可观察的阶段。只有完整请求进入就绪态，只有写入完成才能读取后继帧。</summary>
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WirePhase {
    Handshake,
    Reading,
    Ready,
    Writing,
    Closed,
}

/// <summary>仅记录余段的到达时间和首个完整帧的长度。字节继续由传输持有。</summary>
#[derive(Clone, Copy)]
struct CoalescedTail {
    arrived: ClockSample,
    complete_len: Option<usize>,
}

impl CoalescedTail {
    /// <summary>只查看余段前缀。非法长度仍由下一次收帧处理，不影响当前请求。</summary>
    fn inspect(bytes: &[u8], arrived: ClockSample) -> Self {
        let complete_len = bytes
            .first_chunk::<4>()
            .and_then(|prefix| decode_frame_length(*prefix).ok())
            .map(|body_len| 4 + body_len)
            .filter(|&total| total <= bytes.len());
        Self {
            arrived,
            complete_len,
        }
    }
}

/// <summary>一条有序字节流的独占宿主登记，跨握手、绑定、收帧、处理及写回。</summary>
/// <remarks>端点关闭、出错、取消或读到流尾时，传输须清理输出和物理句柄后释放本对象。
/// 即使宿主已回收逻辑连接，传输仍持有名额和两级登记，直到本对象释放。</remarks>
pub struct WireConnection {
    control: ControlRuntime,
    conn_id: u64,
    peer: Option<VerifiedPeerIdentity>,
    phase: WirePhase,
    bound: bool,
    terminal_write: bool,
    deadline: Option<u64>,
    received: Option<ClockSample>,
    tail: Option<CoalescedTail>,
    input: FrameReadAccumulator,
    lease: Arc<PoolLease>,
    control_registration: Registration,
    host_registration: Registration,
}

impl ControlRuntime {
    /// <summary>在握手前预留连接和排空登记。失败时传输直接关闭句柄，不发起握手。</summary>
    pub fn accept_wire_connection(&self) -> Result<WireConnection, NexusError> {
        self.inner.require_ready()?;
        let host = self.inner.host_gate.register_control_linked()?;
        let control = self.inner.control_gate.register()?;
        let (conn_id, deadline, lease) =
            self.reserve_prebind(CONTROL_HANDSHAKE_TIMEOUT_MS, &host, &control)?;
        let mut connection = WireConnection {
            control: self.clone(),
            conn_id,
            peer: None,
            phase: WirePhase::Handshake,
            bound: false,
            terminal_write: false,
            deadline: Some(deadline),
            received: None,
            tail: None,
            input: FrameReadAccumulator {
                buf: std::collections::VecDeque::with_capacity(MAX_WIRE_FRAME_BYTES),
            },
            lease,
            control_registration: control,
            host_registration: host,
        };
        connection.remaining_ms()?;
        Ok(connection)
    }
}

impl WireConnection {
    /// <summary>当前阶段不代表仍有时间，执行读写前还需调用 `remaining_ms`。</summary>
    #[must_use]
    pub fn phase(&self) -> WirePhase {
        self.phase
    }

    /// <summary>停止接收并立即清空输入。物理清理完成后再由传输释放本对象。</summary>
    fn close(&mut self) {
        if self.phase != WirePhase::Closed {
            self.phase = WirePhase::Closed;
            self.input.clear();
            self.control.disconnect(self.conn_id);
        }
    }

    /// <summary>阶段不符的调用不消耗已有工作。阶段操作失败或展开会永久关闭逻辑连接。</summary>
    fn step<ResultType>(
        &mut self,
        expected: WirePhase,
        operation: impl FnOnce(&mut Self) -> Result<ResultType, NexusError>,
    ) -> Result<ResultType, NexusError> {
        if self.phase == WirePhase::Closed {
            return Err(NexusError::ConnectionClosed);
        }
        if self.phase != expected {
            return Err(NexusError::Busy);
        }
        let result = match catch_unwind(AssertUnwindSafe(|| operation(self))) {
            Ok(result) => result,
            Err(payload) => {
                // 阶段操作可能已经消费输入或提交决定，不能恢复原状态；物理登记仍由传输持有。
                self.close();
                resume_unwind(payload);
            }
        };
        if result.is_err() {
            self.close();
        }
        result
    }

    /// <summary>取阶段与连接两者中较早的截止。就绪请求过处理期限仍交给派发器核对编号并返回忙。</summary>
    fn window(&self) -> Result<(ClockSample, u64), NexusError> {
        self.control.inner.require_ready()?;
        let mut deadline = self.deadline.unwrap_or(u64::MAX);
        if self.bound {
            let (absolute, idle) = self
                .control
                .bound_connection_deadlines(self.conn_id)
                .ok_or(NexusError::ConnectionClosed)?;
            deadline = deadline.min(absolute).min(idle);
        }
        let sample = self.control.inner.clock_guard.sample_verified()?;
        // 取时可能与停机交错。交给传输的剩余预算不能沿用取时之前的就绪判断。
        self.control.inner.require_ready()?;
        if !sample.is_before(deadline) {
            return Err(NexusError::ConnectionClosed);
        }
        Ok((sample, deadline))
    }

    /// <summary>为下一次传输或等待提供保守剩余毫秒数。就绪时返回零表示应立即派发，禁止重启计时。</summary>
    pub fn remaining_ms(&mut self) -> Result<u64, NexusError> {
        self.step(self.phase, |connection| {
            let (sample, mut deadline) = connection.window()?;
            if let Some(received) = connection.received {
                deadline = deadline.min(
                    connection
                        .control
                        .inner
                        .clock_guard
                        .deadline_after(received, CONTROL_PROCESSING_TIMEOUT_MS)?,
                );
            }
            Ok(sample.remaining_ms(deadline))
        })
    }

    /// <summary>仅在传输完成平台身份、TLS 1.3、ALPN 和证书核验后调用一次。仍须以首帧绑定授权。</summary>
    pub fn finish_handshake(&mut self, peer: VerifiedPeerIdentity) -> Result<(), NexusError> {
        self.step(WirePhase::Handshake, |connection| {
            if peer.control_runtime() != connection.control.control_runtime_id() {
                return Err(NexusError::Forbidden);
            }
            connection.deadline = Some(connection.control.finish_wire_handshake(
                connection.conn_id,
                &connection.host_registration,
                &connection.control_registration,
            )?);
            connection.peer = Some(peer);
            connection.phase = WirePhase::Reading;
            Ok(())
        })
    }

    /// <summary>消费至多一帧并返回用掉的字节数。合包剩余部分由调用方暂存，当前应答写完后先交回余段。</summary>
    /// <remarks>空切片不代表流尾。实际流尾须关闭连接。非法长度在复制任何正文前关闭。
    /// 传输须在读取返回时立即提交片段，下一次读取前先提交上次的完整余段。</remarks>
    pub fn receive(&mut self, bytes: &[u8]) -> Result<usize, NexusError> {
        self.step(WirePhase::Reading, |connection| {
            let arrival = connection.control.inner.clock_guard.sample_verified()?;
            let (sample, _) = connection.window()?;
            if bytes.is_empty() {
                return Ok(0);
            }
            let tail = connection.tail.take();
            let read_started_at = tail.map_or(arrival, |pending| pending.arrived);
            let complete_len = tail.and_then(|pending| pending.complete_len);
            if connection.input.buffered_len() == 0 && complete_len.is_none() {
                let limit = connection
                    .control
                    .inner
                    .clock_guard
                    .deadline_after(read_started_at, CONTROL_FRAME_READ_TIMEOUT_MS)?;
                let deadline = connection.deadline.unwrap_or(limit).min(limit);
                if !sample.is_before(deadline) {
                    return Err(NexusError::ConnectionClosed);
                }
                connection.deadline = Some(deadline);
            }
            let (used, complete) = connection.input.push_one(bytes)?;
            // 已确认完整的余帧必须整帧交回，不能让截短的片段沿用已完成读取的状态。
            if complete_len.is_some_and(|expected| !complete || used != expected) {
                return Err(NexusError::ConnectionClosed);
            }
            if complete {
                // 只有上一批已完整到达的帧沿用旧处理起点。半帧补齐时以本次到达时间起算。
                let received_at = if complete_len.is_some() {
                    read_started_at
                } else {
                    arrival
                };
                connection.phase = WirePhase::Ready;
                connection.received = Some(received_at);
                if connection.bound {
                    connection.control.queue_wire_turn(connection.conn_id)?;
                    connection.deadline = None;
                }
                if used < bytes.len() {
                    connection.tail = Some(CoalescedTail::inspect(&bytes[used..], received_at));
                }
            }
            Ok(used)
        })
    }

    /// <summary>按完整收帧时间派发一次并擦除输入。返回的应答由传输独占，发送前仍须执行适用的取钥复核。</summary>
    /// <remarks>就绪时返回 `Busy` 表示其他绑定在先，先驱动其他就绪连接，再重试本帧。
    /// 收到 `CloseConnection` 或错误时不写入。短写共享首个写入截止，禁止重发原请求。</remarks>
    pub fn dispatch(&mut self) -> Result<WireDispatchAction, NexusError> {
        self.step(WirePhase::Ready, |connection| {
            connection.window()?;
            // 未轮到时保留原帧、到达时间和编号。轮次不跨越解析、业务处理或写回。
            if connection.bound && !connection.control.try_take_wire_turn(connection.conn_id)? {
                return Ok(None);
            }
            let mut receipt = WireReceipt {
                received_at: connection
                    .received
                    .take()
                    .ok_or(NexusError::ConnectionClosed)?,
                bound_lease: None,
            };
            let action = connection.control.dispatch_received_wire_frame(
                connection.conn_id,
                connection.peer,
                connection.input.buf.make_contiguous(),
                Some(&mut receipt),
            );
            connection.input.clear();
            if let Some(lease) = receipt.bound_lease {
                connection.lease = lease;
                connection.bound = true;
            }
            match &action {
                WireDispatchAction::CloseConnection => {
                    connection.close();
                    return Ok(Some(action));
                }
                WireDispatchAction::SendFrameAndClose(_) => connection.terminal_write = true,
                WireDispatchAction::PreparedGetKey {
                    close_after_send, ..
                } => {
                    connection.terminal_write = *close_after_send;
                }
                WireDispatchAction::SendFrame(_) => {}
            }
            let clock = &connection.control.inner.clock_guard;
            let started = clock.sample_verified()?;
            connection.phase = WirePhase::Writing;
            connection.deadline =
                Some(clock.deadline_after(started, CONTROL_FRAME_WRITE_TIMEOUT_MS)?);
            connection.window()?;
            Ok(Some(action))
        })?
        .ok_or(NexusError::Busy)
    }

    /// <summary>完整写入并清理输出后调用一次。超时或传输失败须关闭，不推断请求未提交。</summary>
    pub fn finish_write(&mut self) -> Result<(), NexusError> {
        self.step(WirePhase::Writing, |connection| {
            connection.window()?;
            if connection.terminal_write {
                connection.close();
            } else {
                connection.phase = WirePhase::Reading;
                connection.deadline = None;
                if let Some(tail) = connection.tail {
                    // 完整帧的读取已结束，写回用时计入其处理预算。半帧继续等待原读取截止。
                    if tail.complete_len.is_some() {
                        connection.received = Some(tail.arrived);
                    } else {
                        let clock = &connection.control.inner.clock_guard;
                        connection.deadline = Some(
                            clock.deadline_after(tail.arrived, CONTROL_FRAME_READ_TIMEOUT_MS)?,
                        );
                        connection.window()?;
                    }
                }
            }
            Ok(())
        })
    }
}

impl Drop for WireConnection {
    /// <summary>异常退出与主动取消共用逻辑关闭，按字段顺序释放缓冲、连接名额和两级登记。</summary>
    fn drop(&mut self) {
        self.close();
    }
}

impl FrameReadAccumulator {
    /// <summary>单帧模式仅保留队首，复用既有长度校验。尾部不复制到第二块收帧区。</summary>
    fn push_one(&mut self, bytes: &[u8]) -> Result<(usize, bool), NexusError> {
        let prefix = 4usize.saturating_sub(self.buf.len()).min(bytes.len());
        self.buf.extend(&bytes[..prefix]);
        let Some(total) = self
            .declared_frame_len()
            .map_err(|_| NexusError::ConnectionClosed)?
        else {
            return Ok((prefix, false));
        };
        let used = prefix + (total - self.buf.len()).min(bytes.len() - prefix);
        self.buf.extend(&bytes[prefix..used]);
        Ok((used, self.buf.len() == total))
    }
}
