use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Connection, ConnectionError, Mode, Stream as YamuxStream, StreamId};

use crate::config::YamuxChannelConfig;
use crate::error::{ClusterError, ClusterResult};
use crate::identity::ChannelKind;

/// 单轮 `poll_fn` 中最多推进的出站开流数量，防止出站开流风暴饿死入站回收与窗口更新。
const MAX_OPENS_PER_POLL: usize = 16;

enum OpenFailure {
    Overloaded,
    Closed(String),
}

/// 在 driver 任务内 `poll_new_outbound` 成功瞬间同步递增 `active_outbound`，
/// 并在移交至 [`ClusterStream`] 后随流析构或调用方超时丢弃 `reply_rx` 时自动原子减回 1，
/// 确保单轮并发开流时 `total_active_streams()` 零滞后、绝不打穿 Yamux `max_num_streams`。
struct OutboundSlotGuard {
    metrics: Arc<DriverMetrics>,
}

impl OutboundSlotGuard {
    fn acquire(metrics: Arc<DriverMetrics>) -> Self {
        metrics.active_outbound.fetch_add(1, Ordering::AcqRel);
        Self { metrics }
    }
}

impl Drop for OutboundSlotGuard {
    fn drop(&mut self) {
        self.metrics.active_outbound.fetch_sub(1, Ordering::AcqRel);
    }
}

type OpenStreamReply = oneshot::Sender<Result<(YamuxStream, OutboundSlotGuard), OpenFailure>>;

#[derive(Debug)]
struct DriverMetrics {
    channel: ChannelKind,
    outbound_opened: AtomicU64,
    outbound_rejected_concurrency: AtomicU64,
    outbound_rejected_queue: AtomicU64,
    outbound_timeouts: AtomicU64,
    inbound_accepted: AtomicU64,
    inbound_dropped: AtomicU64,
    active_outbound: AtomicUsize,
    active_inbound: AtomicUsize,
    closed: AtomicBool,
    aborted: AtomicBool,
}

impl DriverMetrics {
    fn new(channel: ChannelKind) -> Self {
        Self {
            channel,
            outbound_opened: AtomicU64::new(0),
            outbound_rejected_concurrency: AtomicU64::new(0),
            outbound_rejected_queue: AtomicU64::new(0),
            outbound_timeouts: AtomicU64::new(0),
            inbound_accepted: AtomicU64::new(0),
            inbound_dropped: AtomicU64::new(0),
            active_outbound: AtomicUsize::new(0),
            active_inbound: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
        }
    }

    fn total_active_streams(&self) -> usize {
        self.active_outbound
            .load(Ordering::Acquire)
            .saturating_add(self.active_inbound.load(Ordering::Acquire))
    }

    fn is_terminated(&self) -> bool {
        self.aborted.load(Ordering::Acquire) || self.closed.load(Ordering::Acquire)
    }

    fn snapshot(&self) -> YamuxStats {
        YamuxStats {
            channel: self.channel,
            outbound_opened: self.outbound_opened.load(Ordering::Acquire),
            outbound_rejected_concurrency: self
                .outbound_rejected_concurrency
                .load(Ordering::Acquire),
            outbound_rejected_queue: self.outbound_rejected_queue.load(Ordering::Acquire),
            outbound_timeouts: self.outbound_timeouts.load(Ordering::Acquire),
            inbound_accepted: self.inbound_accepted.load(Ordering::Acquire),
            inbound_dropped: self.inbound_dropped.load(Ordering::Acquire),
            active_outbound: self.active_outbound.load(Ordering::Acquire),
            active_inbound: self.active_inbound.load(Ordering::Acquire),
            closed: self.closed.load(Ordering::Acquire),
            aborted: self.aborted.load(Ordering::Acquire),
        }
    }
}

/// Yamux 单通道只读运行统计快照。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YamuxStats {
    pub channel: ChannelKind,
    pub outbound_opened: u64,
    pub outbound_rejected_concurrency: u64,
    pub outbound_rejected_queue: u64,
    pub outbound_timeouts: u64,
    pub inbound_accepted: u64,
    pub inbound_dropped: u64,
    pub active_outbound: usize,
    pub active_inbound: usize,
    pub closed: bool,
    pub aborted: bool,
}

enum StreamLease {
    Outbound {
        _permit: OwnedSemaphorePermit,
        slot: OutboundSlotGuard,
    },
    Inbound {
        metrics: Arc<DriverMetrics>,
    },
}

impl StreamLease {
    fn metrics(&self) -> &DriverMetrics {
        match self {
            Self::Outbound { slot, .. } => &slot.metrics,
            Self::Inbound { metrics } => metrics,
        }
    }
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        if let Self::Inbound { metrics } = self {
            metrics.active_inbound.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// 经 Tokio `AsyncRead`/`AsyncWrite` 适配的 Yamux 逻辑子流。
///
/// - 出站流接管 driver 内已同步计数的 [`OutboundSlotGuard`] 与并发信号量许可，入站流持有 `active_inbound` 守卫；
/// - 读写路径均实时检查 `aborted` 原子标志，确保热吊销触发 [`YamuxHandle::abort_immediately`]
///   时立即拦截继续写出与返回响应，避免优雅冲刷泄漏数据。
pub struct ClusterStream {
    inner: Compat<YamuxStream>,
    lease: StreamLease,
}

impl ClusterStream {
    fn inbound(stream: YamuxStream, metrics: Arc<DriverMetrics>) -> Self {
        metrics.active_inbound.fetch_add(1, Ordering::AcqRel);
        Self {
            inner: stream.compat(),
            lease: StreamLease::Inbound { metrics },
        }
    }

    fn outbound(
        stream: YamuxStream,
        permit: OwnedSemaphorePermit,
        slot: OutboundSlotGuard,
    ) -> Self {
        Self {
            inner: stream.compat(),
            lease: StreamLease::Outbound {
                _permit: permit,
                slot,
            },
        }
    }

    pub fn stream_id(&self) -> StreamId {
        self.inner.get_ref().id()
    }

    pub fn is_aborted(&self) -> bool {
        self.lease.metrics().aborted.load(Ordering::Acquire)
    }

    fn aborted_io_err() -> io::Error {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "cluster yamux stream aborted due to immediate teardown",
        )
    }
}

impl AsyncRead for ClusterStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.is_aborted() {
            return Poll::Ready(Err(Self::aborted_io_err()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClusterStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_aborted() {
            return Poll::Ready(Err(Self::aborted_io_err()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_aborted() {
            return Poll::Ready(Err(Self::aborted_io_err()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_aborted() {
            return Poll::Ready(Err(Self::aborted_io_err()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 可克隆的 Yamux 非阻塞驱动外部控制句柄。
///
/// 支持多任务并发 [`Self::open_stream`]、同步强中止 [`Self::abort_immediately`]、
/// 取消安全的优雅关闭 [`Self::close_with_grace`] 以及只读统计 [`Self::stats`]。
#[derive(Clone)]
pub struct YamuxHandle {
    open_tx: mpsc::Sender<OpenStreamReply>,
    concurrency: Arc<Semaphore>,
    metrics: Arc<DriverMetrics>,
    shutdown_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    abort_tx: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    closed_watch: watch::Receiver<bool>,
    driver_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    default_close_grace: Duration,
}

impl YamuxHandle {
    /// 非阻塞校验并发预算并在 `timeout` 内申请一条出站子流；满额立即返回 [`ClusterError::Overloaded`]。
    ///
    /// 在入口与返回前双核 `is_aborted()`/`is_closed()`，彻底封堵热吊销并发开流竞态窗口。
    pub async fn open_stream(&self, timeout: Duration) -> ClusterResult<ClusterStream> {
        if self.metrics.is_terminated() {
            return Err(ClusterError::ConnectionClosed);
        }
        let permit = match self.concurrency.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.metrics
                    .outbound_rejected_concurrency
                    .fetch_add(1, Ordering::AcqRel);
                return Err(ClusterError::Overloaded {
                    retry_after: Some(Duration::from_secs(1)),
                });
            }
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        match self.open_tx.try_send(reply_tx) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics
                    .outbound_rejected_queue
                    .fetch_add(1, Ordering::AcqRel);
                return Err(ClusterError::Overloaded {
                    retry_after: Some(Duration::from_secs(1)),
                });
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(ClusterError::ConnectionClosed);
            }
        }

        let waited = match tokio::time::timeout(timeout, reply_rx).await {
            Ok(res) => res,
            Err(_) => {
                self.metrics
                    .outbound_timeouts
                    .fetch_add(1, Ordering::AcqRel);
                return Err(ClusterError::Timeout {
                    operation: "yamux_open_stream",
                    timeout,
                });
            }
        };

        let (stream, slot) = match waited {
            Ok(Ok(pair)) => pair,
            Ok(Err(OpenFailure::Overloaded)) => {
                self.metrics
                    .outbound_rejected_concurrency
                    .fetch_add(1, Ordering::AcqRel);
                return Err(ClusterError::Overloaded {
                    retry_after: Some(Duration::from_secs(1)),
                });
            }
            Ok(Err(OpenFailure::Closed(msg))) => {
                return Err(if self.metrics.is_terminated() {
                    ClusterError::ConnectionClosed
                } else {
                    ClusterError::StreamOpenFailed(msg)
                });
            }
            Err(_) => return Err(ClusterError::ConnectionClosed),
        };

        // 返回前二次复核：若等待期间触发了同步强中止或关闭，立即丢弃刚拿到的流与槽位守卫。
        if self.metrics.is_terminated() {
            drop(stream);
            drop(slot);
            return Err(ClusterError::ConnectionClosed);
        }

        self.metrics.outbound_opened.fetch_add(1, Ordering::AcqRel);
        Ok(ClusterStream::outbound(stream, permit, slot))
    }

    /// 触发底层 Yamux 连接异步进入优雅关闭流程（幂等，非阻塞）。
    pub fn trigger_close(&self) {
        if let Some(tx) = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
    }

    /// 同步立即强中止整条 Yamux 连接（不执行优雅冲刷，直接丢弃底层连接并阻断所有流 I/O）。
    ///
    /// 用于 C2 热吊销或协议安全中断：原子置 `aborted = true` 与 `closed = true`，
    /// 立刻中止驱动任务释放底层 TLS/TCP 套接字，所有在途 [`ClusterStream`] 读写即刻报错退出。
    pub fn abort_immediately(&self) {
        self.metrics.aborted.store(true, Ordering::Release);
        self.metrics.closed.store(true, Ordering::Release);
        if let Some(tx) = self
            .abort_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
        // 同步通过 JoinHandle::abort 立即取消驱动任务（即使驱动尚未轮询到 abort_rx 也无延迟释放底层连接）。
        let guard = self.driver_task.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(handle) = guard.as_ref() {
            handle.abort();
        }
    }

    /// 按默认宽限期触发关闭并等待驱动结束，返回 `true` 表示宽限期内优雅退出。
    pub async fn close(&self) -> bool {
        self.close_with_grace(self.default_close_grace).await
    }

    /// 取消安全的带宽限期关闭：使用共享 `watch` 终态等待，调用方 Future 被 Drop 不会丢失 `JoinHandle`。
    pub async fn close_with_grace(&self, grace: Duration) -> bool {
        self.trigger_close();
        if *self.closed_watch.borrow() {
            self.reap_finished_handle();
            return true;
        }
        let mut watch_rx = self.closed_watch.clone();
        let waited = tokio::time::timeout(grace, async move {
            while !*watch_rx.borrow_and_update() {
                if watch_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;

        if waited.is_ok() {
            self.reap_finished_handle();
            return true;
        }

        // 宽限期到期仍未退出：同步强制 abort 并等待任务彻底收敛。
        self.abort_immediately();
        let task = self
            .driver_task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(handle) = task {
            let _ = handle.await;
        }
        false
    }

    fn reap_finished_handle(&self) {
        let mut guard = self.driver_task.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(handle) = guard.as_ref() {
            if handle.is_finished() {
                guard.take();
            }
        }
    }

    pub fn stats(&self) -> YamuxStats {
        self.metrics.snapshot()
    }

    pub fn is_closed(&self) -> bool {
        self.metrics.closed.load(Ordering::Acquire)
    }

    pub fn is_aborted(&self) -> bool {
        self.metrics.aborted.load(Ordering::Acquire)
    }

    pub fn channel(&self) -> ChannelKind {
        self.metrics.channel
    }
}

/// Yamux 入站子流有界接收端。
pub struct YamuxInbound {
    rx: mpsc::Receiver<ClusterStream>,
}

impl YamuxInbound {
    /// 异步接收下一条由非阻塞驱动投递的入站子流；底层连接关闭且队列排空后返回 `None`。
    pub async fn accept_stream(&mut self) -> Option<ClusterStream> {
        self.rx.recv().await
    }

    /// 非阻塞尝试取出一条已就绪的入站子流。
    pub fn try_accept_stream(&mut self) -> Option<ClusterStream> {
        self.rx.try_recv().ok()
    }
}

/// 非阻塞 Yamux 单通道驱动封装（组合 [`YamuxHandle`] 与 [`YamuxInbound`]）。
///
/// 关键不变量：
/// - 每轮优先排空 `poll_next_inbound` 与窗口/回收事件，再按每轮上限推进出站开流；
/// - 开流前跳过已取消的 `reply.is_closed()` 请求并按真实总流数（出站 + 入站）限流，
///   即便偶发 `ConnectionError::TooManyStreams` 也仅拒绝该单次开流，绝不撕毁整条连接；
/// - 入站流仅经 `try_send` 投递，队满直接丢弃不阻塞驱动；支持同步 [`YamuxHandle::abort_immediately`]。
pub struct YamuxDriver {
    handle: YamuxHandle,
    inbound: YamuxInbound,
}

impl YamuxDriver {
    /// 在任意 Tokio 异步双向 I/O（如 mTLS 1.3 `TlsStream<TcpStream>` 或测试 `DuplexStream`）上启动非阻塞 Yamux 驱动。
    pub fn spawn<T>(
        io: T,
        mode: Mode,
        channel: ChannelKind,
        cfg: &YamuxChannelConfig,
    ) -> ClusterResult<Self>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let yamux_cfg = cfg.to_yamux_config()?;
        let max_total_streams = cfg.max_num_streams;
        let mut conn = Connection::new(io.compat(), yamux_cfg, mode);
        let (open_tx, mut open_rx) = mpsc::channel::<OpenStreamReply>(cfg.open_queue_capacity);
        let (inbound_tx, inbound_rx) = mpsc::channel::<ClusterStream>(cfg.inbound_queue_capacity);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let (abort_tx, mut abort_rx) = oneshot::channel::<()>();
        let (closed_watch_tx, closed_watch_rx) = watch::channel(false);
        let metrics = Arc::new(DriverMetrics::new(channel));
        let metrics_for_task = Arc::clone(&metrics);

        let driver_task = tokio::spawn(async move {
            struct ExitGuard {
                metrics: Arc<DriverMetrics>,
                closed_tx: watch::Sender<bool>,
            }
            impl Drop for ExitGuard {
                fn drop(&mut self) {
                    self.metrics.closed.store(true, Ordering::Release);
                    let _ = self.closed_tx.send_replace(true);
                }
            }
            let _exit_guard = ExitGuard {
                metrics: Arc::clone(&metrics_for_task),
                closed_tx: closed_watch_tx,
            };

            let mut pending_open: Option<OpenStreamReply> = None;
            let mut closing = false;

            poll_fn(|cx| {
                // 0. 立即强中止路径：绝不执行 poll_close 优雅冲刷，直接释放连接。
                if metrics_for_task.aborted.load(Ordering::Acquire)
                    || Pin::new(&mut abort_rx).poll(cx).is_ready()
                {
                    metrics_for_task.aborted.store(true, Ordering::Release);
                    drain_pending_opens(
                        &mut pending_open,
                        &mut open_rx,
                        "yamux connection aborted",
                    );
                    return Poll::Ready(());
                }

                if !closing && Pin::new(&mut shutdown_rx).poll(cx).is_ready() {
                    closing = true;
                }
                if closing {
                    drain_pending_opens(
                        &mut pending_open,
                        &mut open_rx,
                        "yamux connection closing",
                    );
                    return match conn.poll_close(cx) {
                        Poll::Ready(_) => Poll::Ready(()),
                        Poll::Pending => Poll::Pending,
                    };
                }

                // 1. 优先排空入站事件与帧状态机（窗口更新、FIN/RST 回收、新入站流）。
                loop {
                    match conn.poll_next_inbound(cx) {
                        Poll::Ready(Some(Ok(stream))) => {
                            let wrapped =
                                ClusterStream::inbound(stream, Arc::clone(&metrics_for_task));
                            if inbound_tx.try_send(wrapped).is_ok() {
                                metrics_for_task
                                    .inbound_accepted
                                    .fetch_add(1, Ordering::AcqRel);
                            } else {
                                // 入站队列满或消费端已关闭时立即 Drop 释放该流并归还 active_inbound。
                                metrics_for_task
                                    .inbound_dropped
                                    .fetch_add(1, Ordering::AcqRel);
                            }
                        }
                        Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                            drain_pending_opens(
                                &mut pending_open,
                                &mut open_rx,
                                "yamux connection closed",
                            );
                            return Poll::Ready(());
                        }
                        Poll::Pending => break,
                    }
                }

                // 2. 按每轮上限非阻塞推进出站开流，先跳过已取消请求并校验真实总流数防 TooManyStreams。
                let mut processed_opens = 0usize;
                while processed_opens < MAX_OPENS_PER_POLL {
                    if pending_open
                        .as_ref()
                        .is_some_and(oneshot::Sender::is_closed)
                    {
                        pending_open = None;
                    }
                    if pending_open.is_none() {
                        match open_rx.poll_recv(cx) {
                            Poll::Ready(Some(reply)) => {
                                if reply.is_closed() {
                                    continue;
                                }
                                pending_open = Some(reply);
                            }
                            Poll::Ready(None) => {
                                closing = true;
                                cx.waker().wake_by_ref();
                                return Poll::Pending;
                            }
                            Poll::Pending => break,
                        }
                    }

                    if pending_open.is_some() {
                        if metrics_for_task.total_active_streams() >= max_total_streams {
                            if let Some(reply) = pending_open.take() {
                                let _ = reply.send(Err(OpenFailure::Overloaded));
                            }
                            processed_opens += 1;
                            continue;
                        }
                        match conn.poll_new_outbound(cx) {
                            Poll::Ready(Ok(stream)) => {
                                // 在 driver 同步点立刻登记 active_outbound；若调用方已丢弃 reply_rx，
                                // OutboundSlotGuard 原地 Drop 自动归还计数，确保本轮后续开流绝不打穿总流数上限。
                                let slot =
                                    OutboundSlotGuard::acquire(Arc::clone(&metrics_for_task));
                                if let Some(reply) = pending_open.take() {
                                    let _ = reply.send(Ok((stream, slot)));
                                }
                                processed_opens += 1;
                            }
                            Poll::Ready(Err(ConnectionError::TooManyStreams)) => {
                                // 极端竞态下即便命中 yamux 内部流上限也只拒绝单次开流，绝不撕毁整条连接。
                                if let Some(reply) = pending_open.take() {
                                    let _ = reply.send(Err(OpenFailure::Overloaded));
                                }
                                processed_opens += 1;
                            }
                            Poll::Ready(Err(err)) => {
                                let msg = err.to_string();
                                drain_pending_opens(&mut pending_open, &mut open_rx, &msg);
                                return Poll::Ready(());
                            }
                            Poll::Pending => break,
                        }
                    }
                }

                if processed_opens > 0 {
                    // yamux 0.14 在 `poll_new_outbound` 新建子流后必须再驱动一次 `poll_next_inbound`
                    // 挂接新流内部通道的 waker 并泵出待发帧；否则空闲连接上 0 < processed_opens < 16 时会漏唤醒挂死。
                    cx.waker().wake_by_ref();
                }

                Poll::Pending
            })
            .await;
        });

        let handle = YamuxHandle {
            open_tx,
            concurrency: Arc::new(Semaphore::new(cfg.max_num_streams)),
            metrics,
            shutdown_tx: Arc::new(Mutex::new(Some(shutdown_tx))),
            abort_tx: Arc::new(Mutex::new(Some(abort_tx))),
            closed_watch: closed_watch_rx,
            driver_task: Arc::new(Mutex::new(Some(driver_task))),
            default_close_grace: cfg.close_grace,
        };
        Ok(Self {
            handle,
            inbound: YamuxInbound { rx: inbound_rx },
        })
    }

    pub async fn open_stream(&self, timeout: Duration) -> ClusterResult<ClusterStream> {
        self.handle.open_stream(timeout).await
    }

    pub async fn accept_stream(&mut self) -> Option<ClusterStream> {
        self.inbound.accept_stream().await
    }

    pub fn abort_immediately(&self) {
        self.handle.abort_immediately();
    }

    pub async fn close(&self) -> bool {
        self.handle.close().await
    }

    pub async fn close_with_grace(&self, grace: Duration) -> bool {
        self.handle.close_with_grace(grace).await
    }

    pub fn stats(&self) -> YamuxStats {
        self.handle.stats()
    }

    pub fn handle(&self) -> YamuxHandle {
        self.handle.clone()
    }

    pub fn into_parts(self) -> (YamuxHandle, YamuxInbound) {
        (self.handle, self.inbound)
    }
}

fn drain_pending_opens(
    pending_open: &mut Option<OpenStreamReply>,
    open_rx: &mut mpsc::Receiver<OpenStreamReply>,
    reason: &str,
) {
    if let Some(reply) = pending_open.take() {
        let _ = reply.send(Err(OpenFailure::Closed(reason.to_string())));
    }
    while let Ok(reply) = open_rx.try_recv() {
        let _ = reply.send(Err(OpenFailure::Closed(reason.to_string())));
    }
}
