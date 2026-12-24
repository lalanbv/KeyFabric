//! Byte streams whose calls give up in time.

use std::cell::Cell;
use std::io;
use std::time::{Duration, Instant};

/// An ordered, unbuffered byte stream. `Ok(0)` from a read means it has ended.
pub(crate) trait TimedStream {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
    fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize>;

    /// Writes part of `buf`, at least one byte, for as long as `deadline` allows.
    ///
    /// Bytes that may have left are never sent again. This default repeats a write whose step
    /// timed out, so it is only right for streams that report what left before a timeout,
    /// as a socket's `send` does. Others keep one write in progress across the steps.
    fn write_by(&mut self, buf: &[u8], deadline: &Deadline) -> io::Result<usize> {
        deadline.retry(|left| self.write_within(buf, left))
    }
}

/// How long the transport waits, in all its steps together, before it asks the host again
/// whether it still wants the connection. This bounds how long a stopping host waits for a
/// silent client.
pub(crate) const ASK_AGAIN: Duration = Duration::from_millis(100);

/// Bounds one wait of the transport. How long the host allows is for `WireConnection` to say.
pub(crate) struct Deadline<'a> {
    now: &'a dyn Fn() -> Instant,
    start: Instant,
    /// Counted from `start`. The host may shorten it, never extend it.
    timeout: Cell<Duration>,
    ask: Option<&'a dyn Fn() -> Option<Duration>>,
    asked: Cell<Instant>,
}

impl<'a> Deadline<'a> {
    pub(crate) fn after(timeout: Duration) -> Self {
        Self::on(&Instant::now, timeout, None)
    }

    /// Also ends early, as if the time were up. `ask` says how much time the host still gives,
    /// or `None` once it no longer wants the connection. It is asked every [`ASK_AGAIN`],
    /// whether the peer is silent or keeps sending a little.
    pub(crate) fn asking(timeout: Duration, ask: &'a dyn Fn() -> Option<Duration>) -> Self {
        Self::on(&Instant::now, timeout, Some(ask))
    }

    fn on(
        now: &'a dyn Fn() -> Instant,
        timeout: Duration,
        ask: Option<&'a dyn Fn() -> Option<Duration>>,
    ) -> Self {
        let start = now();
        Self {
            now,
            start,
            timeout: Cell::new(timeout),
            ask,
            asked: Cell::new(start),
        }
    }

    fn since(&self, earlier: Instant) -> Duration {
        (self.now)().saturating_duration_since(earlier)
    }

    /// `None` once nothing is left.
    pub(crate) fn remaining(&self) -> Option<Duration> {
        self.timeout
            .get()
            .checked_sub(self.since(self.start))
            .filter(|left| !left.is_zero())
    }

    /// How long the next step may take: until the end, or until the host is to be asked.
    /// `None` once the time is up or the host no longer wants the connection.
    pub(crate) fn step(&self) -> Option<Duration> {
        let Some(ask) = self.ask else {
            return self.remaining();
        };
        let mut until_asking = ASK_AGAIN.saturating_sub(self.since(self.asked.get()));
        if until_asking.is_zero() {
            // 同一截止点一旦被拒绝就不可重开，尤其不能因取消与写完成同时到达而续写。
            self.remaining()?;
            let Some(left) = ask() else {
                self.timeout.set(Duration::ZERO);
                return None;
            };
            self.asked.set((self.now)());
            let end = self.since(self.start).saturating_add(left);
            self.timeout.set(self.timeout.get().min(end));
            until_asking = ASK_AGAIN;
        }
        Some(self.remaining()?.min(until_asking))
    }

    /// Repeats `call` after an interruption, always with what is left of the time.
    pub(crate) fn retry<T>(
        &self,
        mut call: impl FnMut(Duration) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            let wait = self
                .step()
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
            match call(wait) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // Only this step is over. The next one finds out whether the time is up.
                Err(error)
                    if self.ask.is_some()
                        && matches!(
                            error.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) => {}
                result => return result,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A clock set by hand, and what the host answers and when it was asked.
    struct Bench {
        origin: Instant,
        at: Cell<Duration>,
        host: Cell<Option<Duration>>,
        asked: std::cell::RefCell<Vec<u64>>,
    }

    impl Bench {
        fn new(host: Option<Duration>) -> Self {
            Self {
                origin: Instant::now(),
                at: Cell::new(Duration::ZERO),
                host: Cell::new(host),
                asked: std::cell::RefCell::default(),
            }
        }

        fn now(&self) -> Instant {
            self.origin + self.at.get()
        }

        fn pass(&self, time: Duration) {
            self.at.set(self.at.get() + time);
        }

        fn ask(&self) -> Option<Duration> {
            self.asked
                .borrow_mut()
                .push(u64::try_from(self.at.get().as_millis()).unwrap());
            self.host.get()
        }

        fn at_ms(&self) -> u128 {
            self.at.get().as_millis()
        }
    }

    fn timed_out<T>() -> io::Result<T> {
        Err(io::ErrorKind::TimedOut.into())
    }

    #[test]
    fn progress_followed_by_silence_does_not_postpone_the_question() {
        let bench = Bench::new(Some(ms(5_000)));
        let (now, ask) = (|| bench.now(), || bench.ask());
        let deadline = Deadline::on(&now, ms(5_000), Some(&ask));
        // Bytes arrive after 90 ms: nothing to ask yet.
        let first = deadline.retry(|wait| {
            assert_eq!(wait, ms(100));
            bench.pass(ms(90));
            Ok(())
        });
        first.unwrap();
        // Then silence, interrupted once: the 10 ms left are shared, not given out again.
        let mut waits = Vec::new();
        let silent = deadline.retry(|wait| {
            waits.push(wait);
            match waits.len() {
                1 => {
                    bench.pass(ms(4));
                    Err::<(), _>(io::ErrorKind::Interrupted.into())
                }
                2 => {
                    bench.pass(wait);
                    bench.host.set(None);
                    timed_out()
                }
                _ => panic!("the host was not asked in time"),
            }
        });
        assert_eq!(silent.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(waits, [ms(10), ms(6)]);
        assert_eq!(*bench.asked.borrow(), [100]);
    }

    #[test]
    fn the_host_may_shorten_the_time_but_not_extend_it() {
        for (host, end, asked) in [
            (ms(30), 130, &[100][..]),
            (ms(9_000), 250, &[100, 200][..]),
            (Duration::ZERO, 100, &[100][..]),
        ] {
            let bench = Bench::new(Some(host));
            let (now, ask) = (|| bench.now(), || bench.ask());
            let deadline = Deadline::on(&now, ms(250), Some(&ask));
            let result = deadline.retry(|wait| {
                bench.pass(wait);
                // A later, longer answer does not give back what was taken.
                if bench.asked.borrow().len() == 1 {
                    bench.host.set(Some(ms(9_000)));
                }
                timed_out::<()>()
            });
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert_eq!(bench.at_ms(), end, "{host:?}");
            assert_eq!(*bench.asked.borrow(), asked, "{host:?}");
        }
    }

    #[test]
    fn a_steady_trickle_is_cut_off_at_the_next_question() {
        let bench = Bench::new(None);
        let (now, ask) = (|| bench.now(), || bench.ask());
        let deadline = Deadline::on(&now, ms(5_000), Some(&ask));
        let read = || {
            deadline.retry(|_| {
                bench.pass(ms(30));
                Ok(())
            })
        };
        let reads = std::iter::from_fn(|| read().ok()).count();
        // At 0, 30, 60 and 90 ms; the next one would begin at 120 ms.
        assert_eq!((reads, bench.at_ms()), (4, 120));
        assert_eq!(*bench.asked.borrow(), [120]);
    }

    /// <summary>停机拒绝是本次等待的终态。迟到的完成通知不能重新取得后续写入预算。</summary>
    #[test]
    fn a_refusal_ends_the_whole_deadline() {
        let bench = Bench::new(None);
        let (now, ask) = (|| bench.now(), || bench.ask());
        let deadline = Deadline::on(&now, ms(5_000), Some(&ask));
        bench.pass(ASK_AGAIN);
        assert_eq!(deadline.step(), None);
        bench.host.set(Some(ms(5_000)));
        assert_eq!(deadline.step(), None);
        assert_eq!(deadline.remaining(), None);
        assert_eq!(*bench.asked.borrow(), [100]);
    }

    #[test]
    fn without_a_host_to_ask_one_wait_covers_what_is_left() {
        let bench = Bench::new(None);
        let now = || bench.now();
        let deadline = Deadline::on(&now, ms(250), None);
        let result = deadline.retry(|wait| {
            assert_eq!(wait, ms(250));
            timed_out::<()>()
        });
        assert!(result.is_err());
        bench.pass(ms(250));
        assert!(deadline.retry(|_| Ok(())).is_err());
    }
}
