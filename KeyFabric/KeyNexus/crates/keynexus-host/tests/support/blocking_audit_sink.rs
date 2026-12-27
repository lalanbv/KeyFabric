use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keynexus_host::HostAuditSink;
use keynexus_types::{HostAuditEvent, NexusError};

/// <summary>模拟外部审计写入尚未返回，由测试线程显式放行。</summary>
pub struct BlockingRecordSink {
    started: Sender<()>,
    release: Mutex<Receiver<()>>,
    calls: AtomicUsize,
}

impl BlockingRecordSink {
    /// <summary>保留显式同步通道，不依赖睡眠或线程调度推断回调已经开始。</summary>
    pub fn new(started: Sender<()>, release: Receiver<()>) -> Arc<Self> {
        Arc::new(Self {
            started,
            release: Mutex::new(release),
            calls: AtomicUsize::new(0),
        })
    }

    /// <summary>返回后端实际进入写入回调的次数。</summary>
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HostAuditSink for BlockingRecordSink {
    /// <summary>本夹具只验证普通审计回调，不参与强制持久审计。</summary>
    fn is_durable(&self) -> bool {
        false
    }

    /// <summary>通知写入已开始，收到放行后才允许回调返回。</summary>
    fn record(&self, _event: &HostAuditEvent) -> Result<(), NexusError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.send(()).unwrap();
        let released = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30));
        assert!(released.is_ok(), "测试未及时放行审计写入回调");
        Ok(())
    }
}
