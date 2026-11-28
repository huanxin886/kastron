use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::sync::{Notify, watch};

use crate::http::body::ResponseLease;
use crate::reload::SnapshotVersion;

/// 高位标记快照已进入退役排空态，低位记录当前活跃租约数，单一原子字彻底消除 `load` 与 `mark_draining` 间 TOCTOU 竞态。
const RETIRED_BIT: usize = 1usize << (usize::BITS - 1);
const LEASE_COUNT_MASK: usize = !RETIRED_BIT;

/// 单个活跃租约最多保留的并发独立任务 Waker 槽位上限（覆盖升级连接分离读/写双任务，同时防止无限增长）。
const MAX_WAKERS_PER_LEASE: usize = 8;

pub(crate) struct SnapshotLeaseInner {
    version: SnapshotVersion,
    next_lease_id: AtomicU64,
    lease_state: AtomicUsize,
    force_cancelled: AtomicBool,
    zero_notify: Notify,
    cancel_tx: watch::Sender<bool>,
    wakers: Mutex<HashMap<u64, Vec<Waker>>>,
}

impl SnapshotLeaseInner {
    fn new(version: SnapshotVersion) -> Arc<Self> {
        let (cancel_tx, _rx) = watch::channel(false);
        Arc::new(Self {
            version,
            next_lease_id: AtomicU64::new(1),
            lease_state: AtomicUsize::new(0),
            force_cancelled: AtomicBool::new(false),
            zero_notify: Notify::new(),
            cancel_tx,
            wakers: Mutex::new(HashMap::new()),
        })
    }

    /// 仅在快照未置位 `RETIRED_BIT` 时原子签发新租约，确保退役快照绝不再接纳新请求。
    fn try_acquire(self: &Arc<Self>) -> Option<SnapshotLease> {
        let mut state = self.lease_state.load(Ordering::Acquire);
        loop {
            if (state & RETIRED_BIT) != 0 {
                return None;
            }
            let count = state & LEASE_COUNT_MASK;
            if count == LEASE_COUNT_MASK {
                return None;
            }
            match self.lease_state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let lease_id = self.next_lease_id.fetch_add(1, Ordering::Relaxed);
                    return Some(SnapshotLease {
                        lease_id,
                        inner: Some(Arc::clone(self)),
                    });
                }
                Err(actual) => state = actual,
            }
        }
    }

    /// 仅在当前已有活跃租约（`count > 0`）的前提下递增计数，绝对保证退役归零后永不从 `0` 涨回 `1`。
    fn try_clone_active(self: &Arc<Self>) -> Option<SnapshotLease> {
        let mut state = self.lease_state.load(Ordering::Acquire);
        loop {
            let count = state & LEASE_COUNT_MASK;
            if count == 0 || count == LEASE_COUNT_MASK {
                return None;
            }
            let next_state = (state & RETIRED_BIT) | (count + 1);
            match self.lease_state.compare_exchange_weak(
                state,
                next_state,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let lease_id = self.next_lease_id.fetch_add(1, Ordering::Relaxed);
                    return Some(SnapshotLease {
                        lease_id,
                        inner: Some(Arc::clone(self)),
                    });
                }
                Err(actual) => state = actual,
            }
        }
    }

    fn active_leases(&self) -> usize {
        self.lease_state.load(Ordering::Acquire) & LEASE_COUNT_MASK
    }

    fn is_draining(&self) -> bool {
        (self.lease_state.load(Ordering::Acquire) & RETIRED_BIT) != 0
    }

    fn mark_draining(&self) {
        self.lease_state.fetch_or(RETIRED_BIT, Ordering::AcqRel);
    }

    fn trigger_force_cancel(&self) {
        let to_wake: Vec<Waker> = match self.wakers.lock() {
            Ok(mut map) => {
                self.force_cancelled.store(true, Ordering::Release);
                map.drain().flat_map(|(_, ws)| ws).collect()
            }
            Err(poisoned) => {
                self.force_cancelled.store(true, Ordering::Release);
                poisoned
                    .into_inner()
                    .drain()
                    .flat_map(|(_, ws)| ws)
                    .collect()
            }
        };
        // 使用 `send_replace(true)` 确保即使此刻尚无接收者，迟订阅者也必然观察到强制取消态。
        self.cancel_tx.send_replace(true);
        for waker in to_wake {
            waker.wake();
        }
    }
}

/// 绑定在单个不可变 [`crate::reload::RuntimeSnapshot`] 上的在途请求租约追踪器（对外只读）。
///
/// 租约签发、退役标记与强制取消由热发布控制器独占，防止外部句柄绕过排空边界。
#[derive(Clone)]
pub struct SnapshotLeaseTracker {
    inner: Arc<SnapshotLeaseInner>,
}

impl fmt::Debug for SnapshotLeaseTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotLeaseTracker")
            .field("version", &self.inner.version)
            .field("active_leases", &self.active_leases())
            .field("draining", &self.is_draining())
            .field("force_cancelled", &self.is_force_cancelled())
            .finish()
    }
}

impl SnapshotLeaseTracker {
    pub(crate) fn new(version: SnapshotVersion) -> Self {
        Self {
            inner: SnapshotLeaseInner::new(version),
        }
    }

    pub fn version(&self) -> SnapshotVersion {
        self.inner.version
    }

    /// 仅当快照仍处于活跃状态（未置退役位）时签发新租约。
    pub(crate) fn try_acquire(&self) -> Option<SnapshotLease> {
        self.inner.try_acquire()
    }

    pub fn active_leases(&self) -> usize {
        self.inner.active_leases()
    }

    pub fn is_draining(&self) -> bool {
        self.inner.is_draining()
    }

    pub fn is_force_cancelled(&self) -> bool {
        self.inner.force_cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn mark_draining(&self) {
        self.inner.mark_draining();
    }

    /// 触发排空超时后的强制取消信号，立即唤醒全部挂起的慢流与写阻塞连接。
    pub(crate) fn trigger_force_cancel(&self) {
        self.inner.mark_draining();
        self.inner.trigger_force_cancel();
    }

    /// 获取只读排空取消信号，供业务流式 handler 感知强制取消。
    pub fn drain_signal(&self) -> SnapshotDrainSignal {
        SnapshotDrainSignal {
            inner: Arc::clone(&self.inner),
            rx: self.inner.cancel_tx.subscribe(),
        }
    }

    /// 异步等待直到当前快照活跃租约归零。
    pub async fn wait_for_zero(&self) {
        loop {
            // `Notify::notified()` 默认惰性，必须先 `pin! + enable()` 注册到等待队列再检查计数，
            // 否则最后一条租约在 `load` 与 `await` 之间释放会丢失唤醒导致死等到 `drain_timeout`。
            let notified = self.inner.zero_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active_leases() == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// 绑定在请求、响应流与升级连接全生命周期上的快照租约（实现 M0 预留的 [`ResponseLease`] trait）。
///
/// 覆盖区间：选定快照 → 请求派发 → 响应头提交 → 写路径确认写出 / 流式响应体完整结束 / 升级连接关闭。
/// 保证在显式 `release()` 或 `Drop` 时至多递减一次活跃计数，并在归零时立即唤醒排空等待者。
pub struct SnapshotLease {
    lease_id: u64,
    inner: Option<Arc<SnapshotLeaseInner>>,
}

impl fmt::Debug for SnapshotLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotLease")
            .field("lease_id", &self.lease_id)
            .field("released", &self.inner.is_none())
            .finish()
    }
}

impl SnapshotLease {
    /// 构造不绑定任何活跃快照的空租约（用于停机短路 `503` 或已转移至连接层的响应槽位）。
    pub(crate) fn noop() -> Self {
        Self {
            lease_id: 0,
            inner: None,
        }
    }

    /// 原子剥离活跃租约所有权（不增减计数），用于提交响应前移交至连接层 `Http1WireInspector`。
    pub(crate) fn take_active(&mut self) -> Option<Self> {
        let inner = self.inner.take()?;
        let lease_id = self.lease_id;
        self.lease_id = 0;
        Some(Self {
            lease_id,
            inner: Some(inner),
        })
    }

    /// 从当前仍活跃的租约克隆一份子租约（保留 `RETIRED_BIT`），严格保证归零后绝不从 `0` 涨回 `1`。
    pub fn try_clone(&self) -> Option<Self> {
        let inner = self.inner.as_ref()?;
        inner.try_clone_active()
    }

    pub fn is_released(&self) -> bool {
        self.inner.is_none()
    }

    pub fn version(&self) -> Option<SnapshotVersion> {
        self.inner.as_ref().map(|i| i.version)
    }

    fn release_once(&mut self) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        // 必须先完成原子递减与归零通知，再取走 Waker 并于锁外析构，杜绝自定义 Waker 析构死锁或 panic 漏减。
        let prev = inner.lease_state.fetch_sub(1, Ordering::AcqRel);
        if (prev & LEASE_COUNT_MASK) == 1 {
            inner.zero_notify.notify_waiters();
        }
        let removed_waker = {
            let mut map = inner
                .wakers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.remove(&self.lease_id)
        };
        drop(removed_waker);
    }
}

impl ResponseLease for SnapshotLease {
    fn release(&mut self) {
        self.release_once();
    }

    fn poll_cancelled(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(inner) = &self.inner else {
            return Poll::Pending;
        };
        if inner.force_cancelled.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        let mut old_wakers: Option<Vec<Waker>> = None;
        let mut evicted_waker: Option<Waker> = None;
        let cancelled = {
            let mut map = inner
                .wakers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if inner.force_cancelled.load(Ordering::Acquire) {
                old_wakers = map.remove(&self.lease_id);
                true
            } else {
                // 允许同一租约同时登记多个独立任务的 Waker（如升级连接 split 后的读/写双任务），
                // 避免写半部覆盖挂起读半部的 Waker 造成强排空漏唤醒。
                let entry = map.entry(self.lease_id).or_default();
                if !entry.iter().any(|existing| existing.will_wake(cx.waker())) {
                    if entry.len() >= MAX_WAKERS_PER_LEASE {
                        evicted_waker = Some(entry.remove(0));
                    }
                    entry.push(cx.waker().clone());
                }
                false
            }
        };
        drop(old_wakers);
        drop(evicted_waker);

        if cancelled {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for SnapshotLease {
    fn drop(&mut self) {
        self.release_once();
    }
}

/// 注入到热发布请求 `Extensions` 中的只读排空取消信号。
///
/// 业务流式 handler 可通过 `req.extensions().get::<SnapshotDrainSignal>()` 订阅排空超时信号；
/// `101 Upgrade` / `CONNECT` 响应的快照租约已由框架在提交给 Hyper 前自动原子移交至连接 I/O，
/// 不再暴露无条件签发入口以杜绝归零后 `0 -> 1` 竞态。
#[derive(Clone)]
pub struct SnapshotDrainSignal {
    inner: Arc<SnapshotLeaseInner>,
    rx: watch::Receiver<bool>,
}

impl fmt::Debug for SnapshotDrainSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotDrainSignal")
            .field("version", &self.inner.version)
            .field("draining", &self.is_draining())
            .field("force_cancelled", &self.is_force_cancelled())
            .finish()
    }
}

impl SnapshotDrainSignal {
    pub fn version(&self) -> SnapshotVersion {
        self.inner.version
    }

    pub fn is_draining(&self) -> bool {
        self.inner.is_draining()
    }

    pub fn is_force_cancelled(&self) -> bool {
        self.inner.force_cancelled.load(Ordering::Acquire)
    }

    /// 异步等待直到当前快照因排空超时触发强制取消。
    pub async fn cancelled(&mut self) {
        if self.is_force_cancelled() || *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if self.is_force_cancelled() || *self.rx.borrow() {
                return;
            }
        }
    }
}
