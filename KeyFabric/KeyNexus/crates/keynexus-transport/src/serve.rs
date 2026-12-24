//! Drives one connection between a verified controller and the host's `WireConnection`.
//!
//! The host decides: which frames are valid, how long each step may take, whose turn it is and
//! what is answered. This only moves bytes, and cleans up in the order the host asks for:
//! buffers and the connection itself first, the host's registration last.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use keynexus_host::ControlRuntime;
use keynexus_host::wire::{
    MAX_WIRE_FRAME_BYTES, SecretWireFrameBuffer, WireConnection, WireDispatchAction, WirePhase,
};
use keynexus_types::NexusError;
use zeroize::Zeroize;

use crate::accept::{AcceptError, ConnectionError, SecureConnection, TlsAcceptor};
use crate::endpoint::Incoming;
use crate::stream::{ASK_AGAIN, Deadline};
use crate::tls::Bytes;

/// Between two attempts while another controller's request is first in line.
const NEXT_TURN: Duration = Duration::from_millis(1);

/// Why a connection ended, other than by the controller closing TLS first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServeError {
    /// The client never became a verified peer.
    Accept(AcceptError),
    /// Includes a controller that simply goes away, which is how KeyScout ends a connection.
    Connection(ConnectionError),
    /// The host closed the connection or refused it a place.
    Host(NexusError),
}

impl core::fmt::Display for ServeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Accept(error) => error.fmt(f),
            Self::Connection(error) => error.fmt(f),
            Self::Host(_) => f.write_str("the host closed the connection"),
        }
    }
}

impl std::error::Error for ServeError {}

impl From<AcceptError> for ServeError {
    fn from(error: AcceptError) -> Self {
        Self::Accept(error)
    }
}

impl From<ConnectionError> for ServeError {
    fn from(error: ConnectionError) -> Self {
        Self::Connection(error)
    }
}

impl From<NexusError> for ServeError {
    fn from(error: NexusError) -> Self {
        Self::Host(error)
    }
}

impl TlsAcceptor {
    /// Serves `client` until either side ends the connection. Run it on a thread of its own:
    /// it waits for this client only, and never holds up another one.
    ///
    /// A place is reserved with the host before anything is read. Whatever the result, the
    /// connection is closed and its buffers are wiped when this returns, and only then does the
    /// host get the place back.
    ///
    /// # Errors
    /// See [`ServeError`]. None of them says that a request was not carried out.
    pub fn serve(&self, control: &ControlRuntime, client: Incoming) -> Result<(), ServeError> {
        // Dropped in reverse order: buffers, connection, registration.
        let mut wire = control.accept_wire_connection()?;
        let mut link = self.accept_for(&mut wire, client)?;
        wire.finish_handshake(link.peer())?;
        let mut input = Bytes::new(MAX_WIRE_FRAME_BYTES);
        loop {
            match wire.phase() {
                WirePhase::Reading => {
                    if input.filled().is_empty() {
                        let wait = time_left(&mut wire)?.min(ASK_AGAIN);
                        match link.read_within(input.spare_mut(), wait) {
                            Ok(0) => return Ok(()),
                            Ok(len) => input.grow(len),
                            // The host says whether there is any time left.
                            Err(ConnectionError::TimedOut) => continue,
                            Err(error) => return Err(error.into()),
                        }
                    }
                    let used = wire.receive(input.filled())?;
                    input.consume(used);
                }
                WirePhase::Ready => match wire.dispatch() {
                    Ok(action) => answer(control, &mut wire, &mut link, action)?,
                    // Another controller came first. The frame stays where it is.
                    Err(NexusError::Busy) if wire.phase() == WirePhase::Ready => {
                        std::thread::sleep(NEXT_TURN);
                    }
                    Err(error) => return Err(error.into()),
                },
                // After its last answer.
                WirePhase::Closed => return Ok(()),
                // `answer` leaves neither behind.
                WirePhase::Handshake | WirePhase::Writing => {
                    return Err(NexusError::Unavailable.into());
                }
            }
        }
    }
}

impl TlsAcceptor {
    /// The handshake, for as long as the host wants it. Its own reason comes first.
    fn accept_for(
        &self,
        wire: &mut WireConnection,
        client: Incoming,
    ) -> Result<SecureConnection, ServeError> {
        for_the_host(wire, |deadline| self.accept_by(client, deadline))
    }
}

/// Runs `step` for as long as the host wants it, asking again every [`ASK_AGAIN`], so that a
/// stopping host or a budget it shortens takes effect midway. The time can only get shorter.
/// When the host refuses, its first reason is the result.
fn for_the_host<T, E: Into<ServeError>>(
    wire: &mut WireConnection,
    step: impl FnOnce(&Deadline) -> Result<T, E>,
) -> Result<T, ServeError> {
    let wire = RefCell::new(wire);
    with_host_budget(|| time_left(&mut wire.borrow_mut()), step)
}

/// <summary>宿主首次拒绝是终态。即使最后一段恰好传完，也不能继续写或覆盖拒绝原因。</summary>
fn with_host_budget<T, E: Into<ServeError>>(
    remaining: impl Fn() -> Result<Duration, NexusError>,
    step: impl FnOnce(&Deadline) -> Result<T, E>,
) -> Result<T, ServeError> {
    let left = remaining()?;
    let refused = Cell::new(None);
    let ask = || {
        if refused.get().is_some() {
            return None;
        }
        remaining().map_err(|error| refused.set(Some(error))).ok()
    };
    let result = step(&Deadline::asking(left, &ask));
    match refused.get() {
        Some(reason) => Err(ServeError::Host(reason)),
        None => result.map_err(Into::into),
    }
}

/// Never zero: what is left may be less than the millisecond the host counts in.
fn time_left(wire: &mut WireConnection) -> Result<Duration, NexusError> {
    Ok(Duration::from_millis(wire.remaining_ms()?.max(1)))
}

fn answer(
    control: &ControlRuntime,
    wire: &mut WireConnection,
    link: &mut SecureConnection,
    action: WireDispatchAction,
) -> Result<(), ServeError> {
    match action {
        WireDispatchAction::SendFrame(mut frame)
        | WireDispatchAction::SendFrameAndClose(mut frame) => {
            let sent = send(wire, link, &frame);
            frame.zeroize();
            sent?;
        }
        WireDispatchAction::PreparedGetKey {
            request_id,
            target,
            mut prepared,
            ..
        } => {
            // Right before sending, so that a revocation until now still counts.
            let mut frame = Box::new(SecretWireFrameBuffer::new());
            control.handoff_get_key_wire_frame(request_id, &target, &mut prepared, &mut frame)?;
            let sent = send(wire, link, frame.as_bytes());
            frame.clear();
            sent?;
        }
        WireDispatchAction::CloseConnection => return Err(NexusError::ConnectionClosed.into()),
    }
    wire.finish_write()?;
    Ok(())
}

/// The whole frame, or nothing more once the host stops or its time is up. Part of it may
/// have left by then, and the connection is closed: nothing is encrypted or sent again.
fn send(
    wire: &mut WireConnection,
    link: &mut SecureConnection,
    frame: &[u8],
) -> Result<(), ServeError> {
    for_the_host(wire, |deadline| link.write_all_by(frame, deadline))
}

/// <summary>取消与完成竞争时分别模拟成功和失败，拒绝后不再取时，首因在两条路径均保留。</summary>
#[test]
fn host_refusal_wins_even_if_the_last_write_completed() {
    for completion in [Ok(()), Err(ConnectionError::TimedOut)] {
        let calls = Cell::new(0);
        let result = with_host_budget(
            || {
                calls.set(calls.get() + 1);
                match calls.get() {
                    1 => Ok(Duration::from_secs(10)),
                    2 => Err(NexusError::Unavailable),
                    _ => Err(NexusError::ConnectionClosed),
                }
            },
            |deadline| {
                std::thread::sleep(ASK_AGAIN);
                assert!(deadline.step().is_none());
                assert!(deadline.step().is_none());
                completion
            },
        );
        assert_eq!(result, Err(ServeError::Host(NexusError::Unavailable)));
        assert_eq!(calls.get(), 2);
    }
}
