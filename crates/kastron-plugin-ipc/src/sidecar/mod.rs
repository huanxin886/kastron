use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};

use crate::config::{HARD_MAX_FRAME_BYTES, HARD_MAX_INFLIGHT};
use crate::error::{IpcError, IpcResult};
use crate::platform::connect_pipe_verified;
use crate::protocol::{
    Cancel, CancelReason, CodecLimits, Frame, Hello, HelloAck, InvokeRequest, InvokeResponse,
    PROTOCOL_VERSION, Ping, Pong, Shutdown, SidecarBootstrap, read_frame, write_frame,
};

type InflightCancelMap = Arc<Mutex<HashMap<u64, watch::Sender<Option<CancelReason>>>>>;

/// 单帧写出超时，防止宿主僵死导致侧车写任务永久卡死。
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// 高优先级控制写通道容量（专送 `Pong` 与过载错误回执，读循环永不阻塞在业务写通道上）。
const CTRL_CHANNEL_CAPACITY: usize = 64;

/// 单次调用请求在侧车处理器内的只读上下文，提供剩余截止时间与协作取消监听。
#[derive(Clone)]
pub struct RequestContext {
    request_id: u64,
    deadline: Instant,
    cancel_rx: watch::Receiver<Option<CancelReason>>,
}

impl RequestContext {
    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_rx.borrow().is_some()
    }

    pub fn cancel_reason(&self) -> Option<CancelReason> {
        *self.cancel_rx.borrow()
    }

    /// 异步挂起直到宿主显式下发 `Cancel` 或运行时触发停机取消，并返回取消原因。
    pub async fn cancelled(&mut self) -> CancelReason {
        if let Some(reason) = *self.cancel_rx.borrow() {
            return reason;
        }
        loop {
            if self.cancel_rx.changed().await.is_err() {
                return CancelReason::HostShutdown;
            }
            if let Some(reason) = *self.cancel_rx.borrow() {
                return reason;
            }
        }
    }
}

/// 插件业务处理器接口。
pub trait SidecarHandler: Send + Sync + 'static {
    fn handle(
        &self,
        ctx: RequestContext,
        req: InvokeRequest,
    ) -> Pin<Box<dyn Future<Output = InvokeResponse> + Send + '_>>;
}

/// RAII 清理守卫：无论请求正常返回、排队取消、超时还是 handler panic，
/// 析构时必移除在途槽位、释放并发许可并唤醒停机等待者。
struct InflightCleanupGuard {
    request_id: u64,
    inflight: InflightCancelMap,
    drained: Arc<Notify>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for InflightCleanupGuard {
    fn drop(&mut self) {
        // 先归还并发信号量许可，再摘除在途映射，确保等待许可的后续排队任务第一时间恢复执行。
        drop(self.permit.take());
        let remaining = {
            let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.request_id);
            guard.len()
        };
        if remaining == 0 {
            self.drained.notify_waiters();
        }
    }
}

/// 侧车进程运行时：负责宿主 PID 校验、引导握手、控制/数据分离双通道全双工收发、并发限流、心跳优先回复、请求取消与优雅停机。
pub struct SidecarRuntime;

impl SidecarRuntime {
    /// 从受控 stdin 一次性读取 [`SidecarBootstrap`] JSON 后清理 stdin 继承位，再启动侧车事件循环。
    pub async fn run_from_stdin<H: SidecarHandler>(handler: Arc<H>) -> IpcResult<()> {
        let bootstrap = read_bootstrap_from_stdin()?;
        Self::run(bootstrap, handler).await
    }

    /// 连接到 `bootstrap.pipe_name` 指定的本地 Named Pipe（先核验 `expected_host_pid`）并运行侧车事件循环。
    pub async fn run<H: SidecarHandler>(
        bootstrap: SidecarBootstrap,
        handler: Arc<H>,
    ) -> IpcResult<()> {
        bootstrap.validate()?;
        let pipe = connect_pipe_verified(&bootstrap.pipe_name, bootstrap.expected_host_pid)?;
        Self::run_on_io(pipe, bootstrap, handler).await
    }

    /// 在任意实现了 `AsyncRead + AsyncWrite + Unpin + Send + 'static` 的传输流上运行侧车循环。
    ///
    /// 该入口同时服务于真实 Named Pipe 与基于 `tokio::io::duplex` 的无外部进程单元测试。
    pub async fn run_on_io<IO, H>(
        io: IO,
        bootstrap: SidecarBootstrap,
        handler: Arc<H>,
    ) -> IpcResult<()>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: SidecarHandler,
    {
        bootstrap.validate()?;
        let (mut reader, mut writer) = tokio::io::split(io);

        let initial_limits = CodecLimits {
            max_frame_bytes: bootstrap.max_frame_bytes,
            max_body_bytes: bootstrap.max_frame_bytes,
            ..CodecLimits::default()
        }
        .clamped();

        let hello = Frame::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            plugin_id: bootstrap.plugin_id.clone(),
            session_token: bootstrap.session_token.clone(),
            max_frame_bytes: u32::try_from(initial_limits.max_frame_bytes).unwrap_or(u32::MAX),
            max_inflight: u32::try_from(bootstrap.max_inflight).unwrap_or(u32::MAX),
        });
        write_frame(&mut writer, &hello, &initial_limits).await?;
        drop(hello);

        let ack: HelloAck = match read_frame(&mut reader, &initial_limits).await? {
            Frame::HelloAck(ack) => ack,
            other => {
                return Err(IpcError::HandshakeFailed(format!(
                    "expected HelloAck from host, received {:?}",
                    other.frame_type()
                )));
            }
        };

        let eff_max_frame = bootstrap
            .max_frame_bytes
            .min(ack.max_frame_bytes as usize)
            .clamp(1024, HARD_MAX_FRAME_BYTES);
        let eff_max_inflight = bootstrap
            .max_inflight
            .min(ack.max_inflight as usize)
            .clamp(1, HARD_MAX_INFLIGHT);
        let limits = CodecLimits {
            max_frame_bytes: eff_max_frame,
            max_body_bytes: eff_max_frame,
            ..CodecLimits::default()
        }
        .clamped();

        // 拆分独立高优先级控制通道（Pong/过载回执）与业务数据通道，读循环永不阻塞在业务写通道上。
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Frame>(CTRL_CHANNEL_CAPACITY);
        let (data_tx, mut data_rx) =
            mpsc::channel::<Frame>(eff_max_inflight.saturating_mul(2).max(16));

        let writer_handle = tokio::spawn(async move {
            loop {
                // 优先排空高优先级控制帧，保障心跳 Pong 与背压回执不被业务大包饥饿。
                let next_frame = match ctrl_rx.try_recv() {
                    Ok(frame) => Some(frame),
                    Err(mpsc::error::TryRecvError::Empty) => {
                        tokio::select! {
                            ctrl = ctrl_rx.recv() => match ctrl {
                                Some(frame) => Some(frame),
                                None => data_rx.recv().await,
                            },
                            data = data_rx.recv() => match data {
                                Some(frame) => Some(frame),
                                None => ctrl_rx.recv().await,
                            },
                        }
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => data_rx.recv().await,
                };
                let Some(frame) = next_frame else {
                    break;
                };
                match tokio::time::timeout(
                    FRAME_WRITE_TIMEOUT,
                    write_frame(&mut writer, &frame, &limits),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(err),
                    Err(_) => {
                        return Err(IpcError::Timeout {
                            operation: "sidecar_write_frame",
                            timeout: FRAME_WRITE_TIMEOUT,
                        });
                    }
                }
            }
            Ok::<(), IpcError>(())
        });

        let semaphore = Arc::new(Semaphore::new(eff_max_inflight));
        let max_tracked_tasks = eff_max_inflight.saturating_mul(2).max(16);
        let inflight: InflightCancelMap = Arc::new(Mutex::new(HashMap::new()));
        let drained = Arc::new(Notify::new());

        let mut shutdown_grace: Option<Duration> = None;
        let mut loop_error: Option<IpcError> = None;

        loop {
            match read_frame(&mut reader, &limits).await {
                Ok(Frame::Ping(Ping { nonce })) => {
                    if ctrl_tx.try_send(Frame::Pong(Pong { nonce })).is_err() {
                        loop_error = Some(IpcError::ConnectionClosed);
                        break;
                    }
                }
                Ok(Frame::Cancel(Cancel { request_id, reason })) => {
                    let guard = inflight.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(cancel_tx) = guard.get(&request_id) {
                        let _ = cancel_tx.send(Some(reason));
                    }
                }
                Ok(Frame::Shutdown(Shutdown { grace_ms })) => {
                    shutdown_grace = Some(Duration::from_millis(grace_ms));
                    break;
                }
                Ok(Frame::InvokeRequest(req)) => {
                    let request_id = req.request_id;
                    let (cancel_tx, cancel_rx) = watch::channel(None);
                    let admit_result = {
                        let mut guard = inflight.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.contains_key(&request_id) {
                            Err(IpcError::ProtocolViolation(format!(
                                "duplicate inflight request_id {request_id}"
                            )))
                        } else if guard.len() >= max_tracked_tasks {
                            Ok(false)
                        } else {
                            guard.insert(request_id, cancel_tx);
                            Ok(true)
                        }
                    };
                    match admit_result {
                        Err(err) => {
                            loop_error = Some(err);
                            break;
                        }
                        Ok(false) => {
                            let mut busy = InvokeResponse::plain(
                                request_id,
                                503,
                                "sidecar concurrency limit reached",
                            );
                            busy.headers
                                .push(("retry-after".to_string(), "1".to_string()));
                            if ctrl_tx.try_send(Frame::InvokeResponse(busy)).is_err() {
                                loop_error = Some(IpcError::ConnectionClosed);
                                break;
                            }
                            continue;
                        }
                        Ok(true) => {}
                    }

                    let mut cleanup_guard = InflightCleanupGuard {
                        request_id,
                        inflight: Arc::clone(&inflight),
                        drained: Arc::clone(&drained),
                        permit: None,
                    };

                    let deadline_dur = Duration::from_millis(req.deadline_ms.max(1));
                    let deadline = Instant::now() + deadline_dur;
                    let ctx = RequestContext {
                        request_id,
                        deadline,
                        cancel_rx: cancel_rx.clone(),
                    };

                    let handler_clone = Arc::clone(&handler);
                    let data_tx_clone = data_tx.clone();
                    let semaphore_clone = Arc::clone(&semaphore);

                    tokio::spawn(async move {
                        let mut cancel_watch = cancel_rx;

                        // 先在截止时间与取消约束下异步等待执行许可，防止前序请求取消清理的短暂窗口导致后续请求误返 503。
                        let acquire_timeout = deadline.saturating_duration_since(Instant::now());
                        let permit = tokio::select! {
                            res = semaphore_clone.acquire_owned() => match res {
                                Ok(p) => p,
                                Err(_) => return,
                            },
                            _ = tokio::time::sleep(acquire_timeout) => return,
                            _ = wait_for_cancel(&mut cancel_watch) => return,
                        };
                        if cancel_watch.borrow().is_some() || Instant::now() >= deadline {
                            drop(permit);
                            return;
                        }
                        cleanup_guard.permit = Some(permit);

                        let remaining_dur = deadline.saturating_duration_since(Instant::now());
                        let mut response_opt: Option<InvokeResponse> = None;
                        let mut handler_fut = handler_clone.handle(ctx, req);
                        tokio::select! {
                            resp = &mut handler_fut => {
                                if cancel_watch.borrow().is_none() {
                                    response_opt = Some(resp);
                                }
                            }
                            _ = tokio::time::sleep(remaining_dur) => {}
                            _ = wait_for_cancel(&mut cancel_watch) => {
                                // 收到取消信号后给协作式 handler 短暂窗口感知 `ctx.cancelled()` 并完成清理，
                                // 同时绝不再向宿主回发该已取消请求的响应帧。
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(100),
                                    &mut handler_fut,
                                )
                                .await;
                            }
                        }

                        // 先释放并发许可与在途槽位，再向业务写通道排队发送响应，防慢宿主背压占用并发配额。
                        drop(cleanup_guard);

                        if let Some(mut resp) = response_opt {
                            resp.request_id = request_id;
                            let _ = data_tx_clone.send(Frame::InvokeResponse(resp)).await;
                        }
                    });
                }
                Ok(
                    Frame::Hello(_)
                    | Frame::HelloAck(_)
                    | Frame::InvokeResponse(_)
                    | Frame::Pong(_),
                ) => {
                    loop_error = Some(IpcError::ProtocolViolation(
                        "unexpected frame received by sidecar runtime".to_string(),
                    ));
                    break;
                }
                Err(IpcError::ConnectionClosed) => {
                    loop_error = Some(IpcError::ConnectionClosed);
                    break;
                }
                Err(err) => {
                    loop_error = Some(err);
                    break;
                }
            }
        }

        if let Some(grace) = shutdown_grace {
            drain_inflight(&inflight, &drained, grace).await;
        } else {
            cancel_all_inflight(&inflight, CancelReason::HostShutdown);
        }

        // 关闭写通道，等待独立写任务刷完所有在途响应与控制帧。
        drop(ctrl_tx);
        drop(data_tx);
        let writer_res = writer_handle.await.unwrap_or_else(|_| {
            Err(IpcError::SidecarUnavailable(
                "sidecar writer task panicked".to_string(),
            ))
        });

        if let Some(err) = loop_error {
            return Err(err);
        }
        writer_res
    }
}

async fn wait_for_cancel(rx: &mut watch::Receiver<Option<CancelReason>>) {
    if rx.borrow().is_some() {
        return;
    }
    while rx.changed().await.is_ok() {
        if rx.borrow().is_some() {
            return;
        }
    }
}

async fn drain_inflight(inflight: &InflightCancelMap, drained: &Arc<Notify>, grace: Duration) {
    let deadline = Instant::now() + grace;
    loop {
        let notified = drained.notified();
        {
            let guard = inflight.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_empty() {
                return;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            cancel_all_inflight(inflight, CancelReason::HostShutdown);
            return;
        }
        let _ = tokio::time::timeout(deadline - now, notified).await;
    }
}

fn cancel_all_inflight(inflight: &InflightCancelMap, reason: CancelReason) {
    let guard = inflight.lock().unwrap_or_else(|e| e.into_inner());
    for tx in guard.values() {
        let _ = tx.send(Some(reason));
    }
}

/// 有界读取 stdin 引导负载（最多 `MAX_BOOTSTRAP_BYTES` 字节），读完即清除管道 stdin 继承位。
pub fn read_bootstrap_from_stdin() -> IpcResult<SidecarBootstrap> {
    SidecarBootstrap::read_from_stdin()
}

#[cfg(test)]
mod tests;
