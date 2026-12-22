//! 跨进程用例的子进程回收：等待有截止，超时或失败时先终止，再限时确认退出。

use std::io;
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use crate::report::Report;

const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// 观察到的退出状态，以及观察时是否仍在截止之前。
struct Exited<T> {
    status: T,
    in_time: bool,
}

/// 只有截止前看到的退出才算按时。截止之后才看到时，无法知道子进程是何时退出的，按超时处理；
/// 子进程已经回收，随后的 [`stop`] 不会再报错。
pub fn wait(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    let exited = watch(child, deadline)?;
    if exited.in_time {
        Ok(exited.status)
    } else {
        Err(io::ErrorKind::TimedOut.into())
    }
}

/// 调用方先报告原失败；这里只在无法确认退出时另报一项。清理只问是否已经退出，不问早晚。
pub fn stop(child: &mut Child, report: &mut Report) {
    let kill = child.kill();
    if let Err(error) = watch(child, Instant::now() + STOP_TIMEOUT) {
        report.fail(
            "peer.cleanup",
            format!("子进程未确认退出：{error}（终止请求 {kill:?}）"),
        );
    }
}

fn watch(child: &mut Child, deadline: Instant) -> io::Result<Exited<ExitStatus>> {
    poll(
        || child.try_wait(),
        || deadline.saturating_duration_since(Instant::now()),
        std::thread::sleep,
    )
}

fn poll<T>(
    mut try_wait: impl FnMut() -> io::Result<Option<T>>,
    remaining: impl Fn() -> Duration,
    mut pause: impl FnMut(Duration),
) -> io::Result<Exited<T>> {
    loop {
        if let Some(status) = try_wait()? {
            // 看到退出之后再读时间：读数仍在截止之前，退出就一定也在截止之前。
            let in_time = !remaining().is_zero();
            return Ok(Exited { status, in_time });
        }
        let remaining = remaining();
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        pause(remaining.min(Duration::from_millis(5)));
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::process::{Command, Stdio};

    use super::*;

    const LIMIT: u64 = 12;

    /// 虚拟时钟：从 `start` 毫秒开始，子进程在 `exits` 毫秒退出，截止为 [`LIMIT`] 毫秒，
    /// 每次暂停多睡 `late` 毫秒。返回结果（是否按时）和结束时的时刻。
    fn observed(start: u64, exits: Option<u64>, late: u64) -> (Result<bool, io::ErrorKind>, u64) {
        let now = Cell::new(start);
        let result = poll(
            || Ok(exits.filter(|at| *at <= now.get())),
            || Duration::from_millis(LIMIT.saturating_sub(now.get())),
            |pause| {
                let pause = u64::try_from(pause.as_millis()).unwrap();
                assert!(pause > 0);
                now.set(now.get() + pause + late);
            },
        );
        let in_time = result.map(|exited| exited.in_time).map_err(|e| e.kind());
        (in_time, now.get())
    }

    #[test]
    fn only_an_exit_seen_before_the_deadline_is_in_time() {
        // 截止前看到。
        assert_eq!(observed(0, Some(0), 0), (Ok(true), 0));
        assert_eq!(observed(0, Some(7), 0), (Ok(true), 10));
        // 第一次查看时截止已过，子进程早已退出。
        assert_eq!(observed(LIMIT, Some(0), 0), (Ok(false), LIMIT));
        assert_eq!(observed(LIMIT + 5, Some(0), 0), (Ok(false), LIMIT + 5));
        // 等待之后才看到，期间跨过了截止；恰好到截止也不算按时。
        assert_eq!(observed(0, Some(LIMIT), 0), (Ok(false), LIMIT));
        assert_eq!(observed(0, Some(LIMIT + 1), 8), (Ok(false), 13));
        // 截止时仍在运行。
        let timed_out = Err(io::ErrorKind::TimedOut);
        assert_eq!(observed(0, None, 0), (timed_out, LIMIT));
        assert_eq!(observed(LIMIT, None, 0), (timed_out, LIMIT));
    }

    #[test]
    #[ignore = "a_late_or_running_child_times_out_and_is_cleaned_up 的子进程"]
    fn lingers() {
        // 远长于测试的期限；由父进程终止。
        std::thread::sleep(Duration::from_secs(60));
    }

    fn spawn(test: &str) -> Child {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--ignored"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    fn a_late_or_running_child_times_out_and_is_cleaned_up() {
        // 没有匹配的测试，立即正常退出。
        let mut exited = spawn("none");
        assert!(
            wait(&mut exited, Instant::now() + STOP_TIMEOUT)
                .unwrap()
                .success()
        );
        for mut child in [exited, spawn("child::tests::lingers")] {
            let error = wait(&mut child, Instant::now()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let mut report = Report::default();
            stop(&mut child, &mut report);
            assert_eq!(report.failures(), 0);
            assert!(child.try_wait().unwrap().is_some());
        }
    }
}
