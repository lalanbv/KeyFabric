//! <summary>在同一个原子字上交接控制时钟首次失信与处理器安装。</summary>

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

// 正式构建使用标准库，项目级夹具只替换该状态字的调度。
use super::AtomicU8;

const FAULTED: u8 = 1;
const INSTALLED: u8 = 2;

/// <summary>两个标记只置位。第一次凑齐两个标记的一方负责通知，重入不再触发。</summary>
#[derive(Default)]
pub(super) struct FaultNotification {
    state: AtomicU8,
    handler: OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl FaultNotification {
    /// <summary>只读失信位。安装处理器本身不影响依赖时间的决定。</summary>
    pub(super) fn is_faulted(&self) -> bool {
        self.state.load(Ordering::Acquire) & FAULTED != 0
    }

    /// <summary>仅首次失信且处理器已发布时，由报告故障的线程通知。</summary>
    pub(super) fn latch(&self) {
        if self.state.fetch_or(FAULTED, Ordering::AcqRel) == INSTALLED {
            // 读到安装位即取得对已初始化处理器的可见性，此处不等待安装者。
            let handler = self.handler.get().expect("安装标记必须晚于处理器发布");
            handler();
        }
    }

    /// <summary>成功写入处理器后才发布安装位。此前已失信时，由安装者通知。</summary>
    pub(super) fn install(&self, handler: Arc<dyn Fn() + Send + Sync>) -> bool {
        if self.handler.set(Arc::clone(&handler)).is_err() {
            return false;
        }
        // 两方都在同一修改顺序上读改写，避免分别读取对方的旧值而漏掉通知。
        if self.state.fetch_or(INSTALLED, Ordering::AcqRel) == FAULTED {
            handler();
        }
        true
    }
}
