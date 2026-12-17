//! Byte streams whose calls give up in time.

use std::io;
use std::time::{Duration, Instant};

/// An ordered, unbuffered byte stream. `Ok(0)` from a read means it has ended.
pub(crate) trait TimedStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize>;
}

/// Bounds one wait of the transport. How long the host allows is for `WireConnection` to say.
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

    /// `None` once nothing is left.
    pub(crate) fn remaining(&self) -> Option<Duration> {
        self.timeout
            .checked_sub(self.start.elapsed())
            .filter(|left| !left.is_zero())
    }
}
