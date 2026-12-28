//! The runtime's clock: monotonic and counting while the machine sleeps
//! (`27-runtime-lifecycle-contract.md` §2).

use keyscout_core::RecoveryClock;

pub(crate) struct SystemClock;

impl RecoveryClock for SystemClock {
    #[cfg(windows)]
    fn now_ms(&self) -> Option<u64> {
        let mut ticks = 0;
        // SAFETY: the pointer is valid for the call.
        unsafe {
            windows_sys::Win32::System::WindowsProgramming::QueryInterruptTimePrecise(&mut ticks);
        }
        // In units of 100 ns. It cannot fail, and zero is not a time after boot.
        (ticks != 0).then_some(ticks / 10_000)
    }

    #[cfg(target_os = "linux")]
    fn now_ms(&self) -> Option<u64> {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: the pointer is valid for the call.
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut now) } != 0 {
            return None;
        }
        let seconds = u64::try_from(now.tv_sec).ok()?;
        let nanos = u64::try_from(now.tv_nsec).ok()?;
        seconds.checked_mul(1_000)?.checked_add(nanos / 1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_moves_forward_in_milliseconds() {
        let first = SystemClock.now_ms().unwrap();
        let start = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let passed = SystemClock.now_ms().unwrap() - first;
        let limit = u64::try_from(start.elapsed().as_millis()).unwrap() + 20;
        assert!((40..=limit).contains(&passed), "{passed}");
    }
}
