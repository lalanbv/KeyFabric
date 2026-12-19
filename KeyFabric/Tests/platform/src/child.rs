//! 跨进程用例的子进程回收：等待有截止，超时或失败时先终止，再限时确认退出。

use std::io;
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use crate::report::Report;

const STOP_TIMEOUT: Duration = Duration::from_secs(5);

pub fn wait(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
    }
}

/// 调用方先报告原失败；这里只在无法确认退出时另报一项。
pub fn stop(child: &mut Child, report: &mut Report) {
    let kill = child.kill();
    if let Err(error) = wait(child, Instant::now() + STOP_TIMEOUT) {
        report.fail(
            "peer.cleanup",
            format!("子进程未确认退出：{error}（终止请求 {kill:?}）"),
        );
    }
}
