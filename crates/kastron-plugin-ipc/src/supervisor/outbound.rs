use std::collections::VecDeque;
use std::sync::Mutex;

use bytes::Bytes;
use tokio::sync::{Notify, oneshot};

struct OutboundControl {
    encoded: Bytes,
    on_sent: Option<oneshot::Sender<tokio::time::Instant>>,
}

struct OutboundQueueInner {
    closed: bool,
    max_requests: usize,
    max_controls: usize,
    controls: VecDeque<OutboundControl>,
    cancels: VecDeque<Bytes>,
    requests: VecDeque<(u64, Bytes)>,
}

/// 统一有序出站队列：
/// - 控制帧（`Ping`/`Shutdown`）与针对已写出请求的 `Cancel` 帧享高优先级，绝不被大请求体阻塞；
/// - 针对尚未开始写出的 `InvokeRequest` 收到取消时直接原地摘除，100% 消除“取消早于请求写出”越序竞态。
pub(crate) struct OutboundQueue {
    inner: Mutex<OutboundQueueInner>,
    notify: Notify,
}

impl OutboundQueue {
    pub(crate) fn new(max_requests: usize, max_controls: usize) -> Self {
        Self {
            inner: Mutex::new(OutboundQueueInner {
                closed: false,
                max_requests: max_requests.max(1),
                max_controls: max_controls.max(8),
                controls: VecDeque::new(),
                cancels: VecDeque::new(),
                requests: VecDeque::new(),
            }),
            notify: Notify::new(),
        }
    }

    pub(crate) fn push_control(
        &self,
        encoded: Bytes,
        on_sent: Option<oneshot::Sender<tokio::time::Instant>>,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed || guard.controls.len() >= guard.max_controls {
            return false;
        }
        guard
            .controls
            .push_back(OutboundControl { encoded, on_sent });
        drop(guard);
        self.notify.notify_one();
        true
    }

    pub(crate) fn push_request(&self, request_id: u64, encoded: Bytes) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed || guard.requests.len() >= guard.max_requests {
            return false;
        }
        guard.requests.push_back((request_id, encoded));
        drop(guard);
        self.notify.notify_one();
        true
    }

    /// 若 `request_id` 尚在待写队列中则直接摘除（无需发送 `Cancel`）；
    /// 否则压入高优先级 `cancels` 队列，保证在已开始写出的 `InvokeRequest` 之后紧随发出。
    pub(crate) fn cancel_or_drop_request(&self, request_id: u64, cancel_encoded: Bytes) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return;
        }
        if let Some(pos) = guard.requests.iter().position(|(id, _)| *id == request_id) {
            guard.requests.remove(pos);
            return;
        }
        if guard.cancels.len() < guard.max_controls {
            guard.cancels.push_back(cancel_encoded);
            drop(guard);
            self.notify.notify_one();
        }
    }

    pub(crate) fn close(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        drop(guard);
        self.notify.notify_waiters();
    }

    pub(crate) async fn pop_next(
        &self,
    ) -> Option<(Bytes, Option<oneshot::Sender<tokio::time::Instant>>)> {
        loop {
            let notified = self.notify.notified();
            {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ctrl) = guard.controls.pop_front() {
                    return Some((ctrl.encoded, ctrl.on_sent));
                }
                if let Some(cancel) = guard.cancels.pop_front() {
                    return Some((cancel, None));
                }
                if let Some((_, req)) = guard.requests.pop_front() {
                    return Some((req, None));
                }
                if guard.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}
