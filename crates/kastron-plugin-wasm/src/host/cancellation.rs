use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::watch;

/// 调用方或运行时持有的取消触发器。
///
/// 通过 `Arc<AtomicBool>` 与 `watch::Sender::send_replace(true)` 双重持久化取消状态，
/// 即使调用 [`CancellationToken::cancel`] 时当前没有任何订阅者，后续派生的 [`CancellationSignal`]
/// 也会立即观测到已取消状态，绝不丢失通知。
#[derive(Clone, Debug)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    tx: watch::Sender<bool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            tx,
        }
    }

    /// 触发取消并持久化状态，同时唤醒全部等待中的信号监听者（幂等）。
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// 派生一个可克隆的只读取消信号。
    pub fn signal(&self) -> CancellationSignal {
        CancellationSignal {
            cancelled: Arc::clone(&self.cancelled),
            rx: self.tx.subscribe(),
        }
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

/// 供插件执行期与异步宿主 I/O 监听的取消信号。
#[derive(Clone, Debug)]
pub struct CancellationSignal {
    cancelled: Arc<AtomicBool>,
    rx: watch::Receiver<bool>,
}

impl CancellationSignal {
    /// 创建一个永不触发取消的哨兵信号（便于默认调用与单元测试）。
    pub fn never() -> Self {
        let (_tx, rx) = watch::channel(false);
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            rx,
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || *self.rx.borrow()
    }

    /// 异步等待直至取消触发；若已处于取消状态则立即返回。
    ///
    /// 若对应的 [`CancellationToken`] 已被销毁而未显式调用 `cancel()`，
    /// 视为不会主动触发取消（保持 pending，由截止时间兜底），避免临时创建的 `never()` 信号误触发。
    pub async fn cancelled(&mut self) {
        if self.is_cancelled() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if self.is_cancelled() {
                return;
            }
        }
        if self.is_cancelled() {
            return;
        }
        std::future::pending::<()>().await;
    }
}

/// 组合运行时停机信号与单次调用取消信号的统一等待器。
#[derive(Clone, Debug)]
pub(crate) struct CombinedCancellation {
    runtime_shutdown: CancellationSignal,
    request_cancel: Option<CancellationSignal>,
}

impl CombinedCancellation {
    pub(crate) fn new(
        runtime_shutdown: CancellationSignal,
        request_cancel: Option<CancellationSignal>,
    ) -> Self {
        Self {
            runtime_shutdown,
            request_cancel,
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.runtime_shutdown.is_cancelled()
            || self
                .request_cancel
                .as_ref()
                .is_some_and(CancellationSignal::is_cancelled)
    }

    pub(crate) async fn cancelled(&mut self) {
        if self.is_cancelled() {
            return;
        }
        match self.request_cancel.as_mut() {
            None => self.runtime_shutdown.cancelled().await,
            Some(req) => {
                tokio::select! {
                    biased;
                    () = self.runtime_shutdown.cancelled() => {}
                    () = req.cancelled() => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn token_persists_cancel_with_zero_subscribers_and_wakes_all_signals() {
        let token = CancellationToken::new();
        // 0 订阅者时触发取消必须持久化
        token.cancel();
        assert!(token.is_cancelled());
        let mut late_sig = token.signal();
        assert!(late_sig.is_cancelled());
        late_sig.cancelled().await;

        let token2 = CancellationToken::new();
        let mut s1 = token2.signal();
        let mut s2 = token2.signal();
        assert!(!s1.is_cancelled());

        let waiter = tokio::spawn(async move {
            s1.cancelled().await;
            assert!(s1.is_cancelled());
        });

        token2.cancel();
        waiter.await.expect("waiter completed");
        s2.cancelled().await;
        assert!(s2.is_cancelled());
    }
}
