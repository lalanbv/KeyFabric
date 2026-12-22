//! One request, one reply, over an ordered byte stream (`04-protocol.md` §2, `pairing.md`
//! "拒绝与分帧").
//!
//! The reply's length prefix is judged before any of its body is read. Any failure once the
//! first byte may have left closes the connection: the caller then reports it with
//! `TargetSession::connection_lost`, which turns a write in flight into an unknown result.

use std::io;
use std::ops::{Deref, DerefMut};
use std::time::{Duration, Instant};

use keyscout_core::{MAX_BODY_BYTES, MAX_FRAME_BYTES};
use zeroize::Zeroize;

const PREFIX_BYTES: usize = 4;

/// An ordered byte stream whose calls give up after `timeout`.
///
/// Implementations must not keep readable copies of the bytes once a call returns. `Ok(0)`
/// means the stream has ended. `Interrupted` means that the call did nothing and may be made
/// again. After any other error of a write or flush the same bytes must not be written again:
/// some may have left.
pub trait TimedStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize>;
    /// Pushes out everything written so far.
    fn flush_within(&mut self, timeout: Duration) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeError {
    /// The request is not one complete frame. Nothing was sent; the connection is unchanged.
    InvalidRequest,
    /// The connection was already closed. Nothing was sent.
    Closed,
    /// The stream failed or ended. The request may have been received.
    Lost,
    /// The whole exchange did not finish in time. The request may have been received.
    TimedOut,
    /// The reply's prefix is zero or above the limit; its body was not read.
    InvalidReply,
}

impl core::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidRequest => "request is not one complete frame",
            Self::Closed => "connection is closed",
            Self::Lost => "connection was lost during the exchange",
            Self::TimedOut => "exchange did not finish in time",
            Self::InvalidReply => "reply length is out of range",
        })
    }
}

impl std::error::Error for ExchangeError {}

/// The reply frame, prefix included. Wiped when dropped; it may hold a key.
pub struct ReplyFrame<'a> {
    bytes: &'a mut [u8],
    dirty: &'a mut usize,
}

impl Deref for ReplyFrame<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.bytes
    }
}

impl DerefMut for ReplyFrame<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.bytes
    }
}

impl Drop for ReplyFrame<'_> {
    fn drop(&mut self) {
        self.bytes.zeroize();
        *self.dirty = 0;
    }
}

impl core::fmt::Debug for ReplyFrame<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReplyFrame(..)")
    }
}

struct WipeGuard<'a>(&'a mut [u8]);

impl Drop for WipeGuard<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A connection that carries one exchange at a time.
pub struct FrameConnection<S> {
    /// `None` once closed. Taken out during I/O, so a panicking stream also leaves it closed.
    stream: Option<S>,
    reply: Box<[u8]>,
    /// Length of the previously handed-out reply if its [`ReplyFrame`] was forgotten.
    dirty: usize,
}

impl<S: TimedStream> FrameConnection<S> {
    /// `stream` must already have passed the endpoint, peer and TLS checks.
    #[must_use]
    pub fn new(stream: S) -> Self {
        Self {
            stream: Some(stream),
            reply: vec![0; MAX_FRAME_BYTES].into_boxed_slice(),
            dirty: 0,
        }
    }

    #[must_use]
    pub fn is_open(&self) -> bool {
        self.stream.is_some()
    }

    /// Drops the stream and wipes what a forgotten [`ReplyFrame`] left behind. Later
    /// exchanges return [`ExchangeError::Closed`].
    pub fn close(&mut self) {
        // Wiped first: dropping the stream may panic.
        self.wipe();
        self.stream = None;
    }

    /// Sends one complete frame and reads exactly one reply. `timeout` covers all of it, so a
    /// peer that sends a byte at a time cannot extend it.
    /// A forgotten reply is wiped even if the new request is rejected before sending.
    ///
    /// Bytes after the reply stay in the stream. They would be read as the next reply, whose
    /// `id` the session then refuses.
    pub fn exchange(
        &mut self,
        request: &[u8],
        timeout: Duration,
    ) -> Result<ReplyFrame<'_>, ExchangeError> {
        self.exchange_until(request, &Deadline::after(timeout))
    }

    /// <summary>沿用调用入口的截止时间，绑定与取钥之间不重置等待额度。</summary>
    pub(crate) fn exchange_until(
        &mut self,
        request: &[u8],
        deadline: &Deadline,
    ) -> Result<ReplyFrame<'_>, ExchangeError> {
        self.wipe();
        let declared = request
            .first_chunk::<PREFIX_BYTES>()
            .and_then(|prefix| body_len(*prefix));
        if declared.is_none_or(|len| PREFIX_BYTES + len != request.len()) {
            return Err(ExchangeError::InvalidRequest);
        }
        let mut stream = self.stream.take().ok_or(ExchangeError::Closed)?;
        // Wipes the buffer on failure, and when the stream panics.
        let guard = WipeGuard(&mut self.reply);
        let len = transfer(&mut stream, request, guard.0, deadline)?;
        self.stream = Some(stream);
        std::mem::forget(guard);
        self.dirty = len;
        Ok(ReplyFrame {
            bytes: &mut self.reply[..len],
            dirty: &mut self.dirty,
        })
    }
}

impl<S> FrameConnection<S> {
    /// 仅清理被遗忘的旧应答长度；正常释放的 ReplyFrame 已经清零自身切片。
    fn wipe(&mut self) {
        if self.dirty > 0 {
            self.reply[..self.dirty].zeroize();
            self.dirty = 0;
        }
    }
}

impl<S> Drop for FrameConnection<S> {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The body length a prefix declares, if the contract allows it.
fn body_len(prefix: [u8; PREFIX_BYTES]) -> Option<usize> {
    let len = usize::try_from(u32::from_be_bytes(prefix)).ok()?;
    (1..=MAX_BODY_BYTES).contains(&len).then_some(len)
}

/// Bounds this wait only. It is not the session's recovery clock and says nothing about
/// what the host has decided.
pub(crate) struct Deadline {
    start: Instant,
    timeout: Duration,
}

impl Deadline {
    pub(crate) fn after(timeout: Duration) -> Self {
        Self {
            start: Instant::now(),
            timeout,
        }
    }

    pub(crate) fn remaining(&self) -> Result<Duration, ExchangeError> {
        self.timeout
            .checked_sub(self.start.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or(ExchangeError::TimedOut)
    }
}

fn transfer<S: TimedStream>(
    stream: &mut S,
    request: &[u8],
    reply: &mut [u8],
    deadline: &Deadline,
) -> Result<usize, ExchangeError> {
    let mut sent = 0;
    while sent < request.len() {
        let rest = &request[sent..];
        sent += step(rest.len(), deadline, |left| stream.write_within(rest, left))?;
    }
    while retry(stream.flush_within(deadline.remaining()?))?.is_none() {}

    fill(stream, &mut reply[..PREFIX_BYTES], deadline)?;
    let prefix = *reply.first_chunk().ok_or(ExchangeError::InvalidReply)?;
    let total = PREFIX_BYTES + body_len(prefix).ok_or(ExchangeError::InvalidReply)?;
    fill(stream, &mut reply[PREFIX_BYTES..total], deadline)?;
    // A reply that only completed after the limit is not delivered.
    deadline.remaining()?;
    Ok(total)
}

fn fill<S: TimedStream>(
    stream: &mut S,
    buf: &mut [u8],
    deadline: &Deadline,
) -> Result<(), ExchangeError> {
    let mut filled = 0;
    while filled < buf.len() {
        let rest = &mut buf[filled..];
        filled += step(rest.len(), deadline, |left| stream.read_within(rest, left))?;
    }
    Ok(())
}

/// One stream call: how many bytes moved, or 0 when it was merely interrupted.
fn step(
    room: usize,
    deadline: &Deadline,
    call: impl FnOnce(Duration) -> io::Result<usize>,
) -> Result<usize, ExchangeError> {
    match retry(call(deadline.remaining()?))? {
        None => Ok(0),
        // Ended, or claims more than it was given.
        Some(n) if n == 0 || n > room => Err(ExchangeError::Lost),
        Some(n) => Ok(n),
    }
}

/// `None` asks for another try. The error itself is dropped: its text may name the endpoint.
fn retry<T>(result: io::Result<T>) -> Result<Option<T>, ExchangeError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) => match error.kind() {
            io::ErrorKind::Interrupted => Ok(None),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Err(ExchangeError::TimedOut),
            _ => Err(ExchangeError::Lost),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(30);

    /// Hands out `bytes`, then ends or panics.
    struct Canned {
        bytes: Vec<u8>,
        panic_at_end: bool,
    }

    impl TimedStream for Canned {
        fn read_within(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
            assert!(!(self.bytes.is_empty() && self.panic_at_end), "synthetic");
            let n = self.bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&self.bytes[..n]);
            self.bytes.drain(..n);
            Ok(n)
        }
        fn write_within(&mut self, buf: &[u8], _: Duration) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush_within(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
    }

    fn canned(bytes: &[u8], panic_at_end: bool) -> FrameConnection<Canned> {
        FrameConnection::new(Canned {
            bytes: bytes.to_vec(),
            panic_at_end,
        })
    }

    const REQUEST: &[u8] = b"\0\0\0\x02{}";
    const REPLY: &[u8] = b"\0\0\0\x09synthetic";

    #[test]
    fn reply_bytes_are_wiped_after_use_and_after_a_failure() {
        let mut conn = canned(REPLY, false);
        assert_eq!(&*conn.exchange(REQUEST, LONG).unwrap(), REPLY);
        assert!(conn.reply.iter().all(|&b| b == 0));

        let mut conn = canned(&REPLY[..9], false);
        assert_eq!(
            conn.exchange(REQUEST, LONG).err(),
            Some(ExchangeError::Lost)
        );
        assert!(conn.reply.iter().all(|&b| b == 0));
    }

    #[test]
    fn a_leaked_reply_is_wiped_by_the_next_exchange() {
        let mut conn = canned(&[REPLY, b"\0\0\0\x01x"].concat(), false);
        std::mem::forget(conn.exchange(REQUEST, LONG).unwrap());
        assert!(conn.reply.iter().any(|&b| b != 0));
        std::mem::forget(conn.exchange(REQUEST, LONG).unwrap());
        assert!(conn.reply[5..].iter().all(|&b| b == 0));
    }

    /// <summary>格式错误的请求仍应清除旧应答，但不关闭连接或消费下一笔应答。</summary>
    #[test]
    fn an_invalid_request_wipes_a_forgotten_reply_without_closing() {
        let mut conn = canned(&[REPLY, REPLY].concat(), false);
        std::mem::forget(conn.exchange(REQUEST, LONG).unwrap());
        assert!(conn.reply.iter().any(|&byte| byte != 0));

        assert_eq!(
            conn.exchange(b"\0\0\0\x02{", LONG).err(),
            Some(ExchangeError::InvalidRequest)
        );
        assert!(conn.is_open());
        assert!(conn.reply.iter().all(|&byte| byte == 0));
        assert_eq!(conn.dirty, 0);
        assert!(conn.exchange(REQUEST, LONG).is_ok());
    }

    #[test]
    fn closing_wipes_a_leaked_reply_at_once() {
        let mut conn = canned(REPLY, false);
        std::mem::forget(conn.exchange(REQUEST, LONG).unwrap());
        assert!(conn.reply.iter().any(|&b| b != 0));
        conn.close();
        assert!(conn.reply.iter().all(|&b| b == 0));
        assert_eq!(
            conn.exchange(REQUEST, LONG).err(),
            Some(ExchangeError::Closed)
        );
    }

    #[test]
    fn a_panicking_stream_leaves_no_reply_bytes() {
        let mut conn = canned(&REPLY[..9], true);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            conn.exchange(REQUEST, LONG).is_ok()
        }));
        assert!(caught.is_err());
        assert!(!conn.is_open());
        assert!(conn.reply.iter().all(|&b| b == 0));
    }
}
