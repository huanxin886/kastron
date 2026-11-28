//! `yamux` 非阻塞专属驱动、零 `unsafe` 适配器与背压观测 I/O 原语。

use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_io::{AsyncRead as FuturesRead, AsyncWrite as FuturesWrite};
use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use yamux::{Config, Connection, Mode, Stream as YamuxStream};

pub const SPLIT_SEND_SIZE: usize = 16 * 1024;
pub const OPEN_QUEUE_CAPACITY: usize = 64;
pub const INBOUND_QUEUE_CAPACITY: usize = 64;

/// 零 `unsafe` 的 `tokio::net::TcpStream` -> `futures_io::{AsyncRead, AsyncWrite}` 适配器。
struct TokioTcpCompat(TcpStream);

impl FuturesRead for TokioTcpCompat {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl FuturesWrite for TokioTcpCompat {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// 区分「并发限流/队列满拒流」与「超时/连接关闭故障」，便于精确解耦统计指标。
#[derive(Debug, Clone)]
pub enum OpenError {
    ConcurrencyLimit,
    QueueFull,
    Timeout,
    Closed(String),
}

impl OpenError {
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, Self::ConcurrencyLimit | Self::QueueFull)
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConcurrencyLimit => f.write_str("outbound stream concurrency limit reached"),
            Self::QueueFull => f.write_str("outbound open queue full"),
            Self::Timeout => f.write_str("timed out waiting for yamux driver to open stream"),
            Self::Closed(reason) => write!(f, "mux connection closed: {reason}"),
        }
    }
}

/// 写端窗口背压观测指标。
#[derive(Debug, Clone, Default)]
pub struct WriteBackpressureMetrics {
    pub bytes_written: usize,
    pub bytes_before_first_stall: Option<usize>,
    pub stall_events: usize,
    pub total_stall: Duration,
    pub max_single_stall: Duration,
}

pub async fn stream_read_exact(stream: &mut YamuxStream, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, buf)).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF on yamux stream",
            ));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

pub async fn stream_write_all(stream: &mut YamuxStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, buf)).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer to yamux stream",
            ));
        }
        buf = &buf[n..];
    }
    Ok(())
}

/// 分块写入并观测每次 `poll_write` 因流发送窗口耗尽进入的真实持续阻塞（区分瞬间单次 Pending 与持续超窗停滞）。
pub async fn stream_write_all_instrumented(
    stream: &mut YamuxStream,
    total_bytes: usize,
    chunk: &[u8],
    stall_threshold: Duration,
    written_counter: &AtomicUsize,
    first_stall_notify: Option<&Notify>,
) -> io::Result<WriteBackpressureMetrics> {
    let mut metrics = WriteBackpressureMetrics::default();
    let mut notified_stall = false;

    while metrics.bytes_written < total_bytes {
        let remaining = total_bytes - metrics.bytes_written;
        let to_send = remaining.min(chunk.len());
        let mut slice = &chunk[..to_send];

        while !slice.is_empty() {
            let mut pending_since: Option<Instant> = None;
            let mut stall_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let n = poll_fn(|cx| match Pin::new(&mut *stream).poll_write(cx, slice) {
                Poll::Ready(res) => Poll::Ready(res),
                Poll::Pending => {
                    if pending_since.is_none() {
                        pending_since = Some(Instant::now());
                        if !notified_stall {
                            stall_sleep = Some(Box::pin(tokio::time::sleep(stall_threshold)));
                        }
                    }
                    // 仅当同一笔 `poll_write` 持续 `Pending` 达到 `stall_threshold` 时才判定为真实窗口耗尽停滞。
                    if !notified_stall {
                        if let Some(timer) = stall_sleep.as_mut() {
                            if timer.as_mut().poll(cx).is_ready() {
                                notified_stall = true;
                                stall_sleep = None;
                                if let Some(notify) = first_stall_notify {
                                    notify.notify_one();
                                }
                            }
                        }
                    }
                    Poll::Pending
                }
            })
            .await?;

            if let Some(started) = pending_since {
                let waited = started.elapsed();
                if waited >= stall_threshold {
                    if metrics.bytes_before_first_stall.is_none() {
                        metrics.bytes_before_first_stall = Some(metrics.bytes_written);
                    }
                    metrics.stall_events += 1;
                    metrics.total_stall += waited;
                    if waited > metrics.max_single_stall {
                        metrics.max_single_stall = waited;
                    }
                }
            }

            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer to yamux stream",
                ));
            }
            slice = &slice[n..];
            metrics.bytes_written += n;
            written_counter.store(metrics.bytes_written, Ordering::Release);
        }
    }

    Ok(metrics)
}

pub async fn stream_flush(stream: &mut YamuxStream) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await
}

pub async fn stream_close(stream: &mut YamuxStream) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_close(cx)).await
}

pub fn build_yamux_config(max_streams: usize, max_conn_window: usize) -> Config {
    let mut cfg = Config::default();
    cfg.set_max_num_streams(max_streams)
        .set_max_connection_receive_window(Some(max_conn_window))
        .set_split_send_size(SPLIT_SEND_SIZE)
        .set_read_after_close(true);
    cfg
}

type OpenStreamReply = oneshot::Sender<Result<YamuxStream, String>>;

/// 专属驱动任务的外部控制句柄（提供有界并发开流、自定义预算视图与优雅关闭）。
#[derive(Clone)]
pub struct MuxHandle {
    open_tx: mpsc::Sender<OpenStreamReply>,
    concurrency: Arc<Semaphore>,
    dropped_inbound: Arc<AtomicUsize>,
    shutdown_tx: Arc<std::sync::Mutex<Option<oneshot::Sender<()>>>>,
}

/// 绑定信号量许可的出站子流，Drop 时自动归还并发额度。
pub struct PermittedStream {
    pub stream: YamuxStream,
    _permit: OwnedSemaphorePermit,
}

impl MuxHandle {
    /// 复用同一条底层 TCP/Yamux 连接，但绑定独立的并发开流预算（用于单连接拆分信号量对照）。
    pub fn with_budget(&self, concurrency: Arc<Semaphore>) -> Self {
        Self {
            open_tx: self.open_tx.clone(),
            concurrency,
            dropped_inbound: Arc::clone(&self.dropped_inbound),
            shutdown_tx: Arc::clone(&self.shutdown_tx),
        }
    }

    /// 非阻塞校验并发额度并在 `timeout` 内向专属驱动申请一条出站子流；满额立即拒绝不堆积。
    pub async fn try_open_stream(&self, timeout: Duration) -> Result<PermittedStream, OpenError> {
        let permit = self
            .concurrency
            .clone()
            .try_acquire_owned()
            .map_err(|_| OpenError::ConcurrencyLimit)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        match self.open_tx.try_send(reply_tx) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => return Err(OpenError::QueueFull),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(OpenError::Closed("driver open channel closed".to_owned()));
            }
        }
        let waited = tokio::time::timeout(timeout, reply_rx)
            .await
            .map_err(|_| OpenError::Timeout)?;
        let stream = waited
            .map_err(|_| OpenError::Closed("driver terminated before opening stream".to_owned()))?
            .map_err(OpenError::Closed)?;
        Ok(PermittedStream {
            stream,
            _permit: permit,
        })
    }

    pub fn shutdown(&self) {
        if let Some(tx) = self
            .shutdown_tx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = tx.send(());
        }
    }

    pub fn dropped_inbound_count(&self) -> usize {
        self.dropped_inbound.load(Ordering::Acquire)
    }
}

/// 限时等待任务自然收尾；到期仍未退出则主动 `abort` 并二次 `await` 确保绝不遗留孤儿任务。
pub async fn join_or_abort(mut task: JoinHandle<()>, grace: Duration) -> bool {
    if tokio::time::timeout(grace, &mut task).await.is_ok() {
        return true;
    }
    task.abort();
    let _ = task.await;
    false
}

/// 启动单一专属持续轮询任务托管 `yamux::Connection`。
///
/// 关键不变量：驱动循环绝不 `.await` 业务处理或阻塞等待入站队列空位；
/// 入站流经 `try_send` 移交，队满立即丢弃该流以保全整条连接的帧调度与窗口更新活性。
pub fn spawn_yamux_driver(
    tcp: TcpStream,
    cfg: Config,
    mode: Mode,
    max_concurrent_outbound: usize,
) -> (MuxHandle, mpsc::Receiver<YamuxStream>, JoinHandle<()>) {
    let _ = tcp.set_nodelay(true);
    let mut conn = Connection::new(TokioTcpCompat(tcp), cfg, mode);
    let (open_tx, mut open_rx) = mpsc::channel::<OpenStreamReply>(OPEN_QUEUE_CAPACITY);
    let (inbound_tx, inbound_rx) = mpsc::channel::<YamuxStream>(INBOUND_QUEUE_CAPACITY);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let dropped_inbound = Arc::new(AtomicUsize::new(0));
    let dropped_for_driver = Arc::clone(&dropped_inbound);

    let driver_task = tokio::spawn(async move {
        let mut pending_open: Option<OpenStreamReply> = None;
        let mut closing = false;

        poll_fn(|cx| {
            if !closing && Pin::new(&mut shutdown_rx).poll(cx).is_ready() {
                closing = true;
            }
            if closing {
                if let Some(reply) = pending_open.take() {
                    let _ = reply.send(Err("mux connection closing".to_owned()));
                }
                while let Ok(reply) = open_rx.try_recv() {
                    let _ = reply.send(Err("mux connection closing".to_owned()));
                }
                return match conn.poll_close(cx) {
                    Poll::Ready(_) => Poll::Ready(()),
                    Poll::Pending => Poll::Pending,
                };
            }

            // 1. 非阻塞推进待开的出站子流请求。
            loop {
                if pending_open.is_none() {
                    match open_rx.poll_recv(cx) {
                        Poll::Ready(Some(reply)) => pending_open = Some(reply),
                        Poll::Ready(None) => {
                            closing = true;
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        Poll::Pending => break,
                    }
                }
                if pending_open.is_some() {
                    match conn.poll_new_outbound(cx) {
                        Poll::Ready(Ok(stream)) => {
                            if let Some(reply) = pending_open.take() {
                                let _ = reply.send(Ok(stream));
                            }
                        }
                        Poll::Ready(Err(err)) => {
                            if let Some(reply) = pending_open.take() {
                                let _ = reply.send(Err(err.to_string()));
                            }
                            return Poll::Ready(());
                        }
                        Poll::Pending => break,
                    }
                }
            }

            // 2. 持续排空入站事件驱动 Yamux 状态机（帧读写、ACK、窗口更新）。
            loop {
                match conn.poll_next_inbound(cx) {
                    Poll::Ready(Some(Ok(stream))) => {
                        if inbound_tx.try_send(stream).is_err() {
                            dropped_for_driver.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                        if let Some(reply) = pending_open.take() {
                            let _ = reply.send(Err("yamux connection closed".to_owned()));
                        }
                        return Poll::Ready(());
                    }
                    Poll::Pending => break,
                }
            }

            Poll::Pending
        })
        .await;
    });

    let handle = MuxHandle {
        open_tx,
        concurrency: Arc::new(Semaphore::new(max_concurrent_outbound)),
        dropped_inbound,
        shutdown_tx: Arc::new(std::sync::Mutex::new(Some(shutdown_tx))),
    };
    (handle, inbound_rx, driver_task)
}
