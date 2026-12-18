//! Byte streams whose calls give up in time.

use std::cell::Cell;
use std::io;
use std::time::{Duration, Instant};

/// An ordered, unbuffered byte stream. `Ok(0)` from a read means it has ended.
pub(crate) trait TimedStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize>;
}

/// How long a wait may last before the host is asked again whether it still wants the
/// connection. This bounds how long a stopping host waits for a silent client.
pub(crate) const ASK_AGAIN: Duration = Duration::from_millis(100);

/// Bounds one wait of the transport. How long the host allows is for `WireConnection` to say.
pub(crate) struct Deadline<'a> {
    start: Instant,
    timeout: Duration,
    wanted: Option<&'a dyn Fn() -> bool>,
    asked: Cell<Instant>,
}

impl<'a> Deadline<'a> {
    pub(crate) fn after(timeout: Duration) -> Self {
        let start = Instant::now();
        Self {
            start,
            timeout,
            wanted: None,
            asked: Cell::new(start),
        }
    }

    /// Also ends early, as if the time were up, once `wanted` says no. It is asked every
    /// [`ASK_AGAIN`], whether the peer is silent or keeps sending a little.
    pub(crate) fn while_wanted(timeout: Duration, wanted: &'a dyn Fn() -> bool) -> Self {
        Self {
            wanted: Some(wanted),
            ..Self::after(timeout)
        }
    }

    /// `None` once nothing is left.
    pub(crate) fn remaining(&self) -> Option<Duration> {
        self.timeout
            .checked_sub(self.start.elapsed())
            .filter(|left| !left.is_zero())
    }

    /// Repeats `call` after an interruption, always with what is left of the time.
    pub(crate) fn retry<T>(
        &self,
        mut call: impl FnMut(Duration) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            if let Some(wanted) = self.wanted {
                if self.asked.get().elapsed() >= ASK_AGAIN {
                    if !wanted() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    self.asked.set(Instant::now());
                }
            }
            let left = self
                .remaining()
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
            let wait = self.wanted.map_or(left, |_| left.min(ASK_AGAIN));
            match call(wait) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // Only this step is over.
                Err(error)
                    if wait < left
                        && matches!(
                            error.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) => {}
                result => return result,
            }
        }
    }
}
