use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::future::{Future, pending};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::body::Body;
use axum::response::IntoResponse;
use http::{HeaderValue, Request, Response};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tower_service::Service;

use crate::core::error::{
    DefaultJsonErrorRenderer, KastronError, finalize_response, install_sanitized_panic_hook,
};
use crate::core::router::{KastronApp, MAX_TIMEOUT_DURATION};
use crate::core::types::{RequestId, RequestOutcomeStats, RuntimeTelemetry};
use crate::http::body::response::ConnInFlightSignal;
use crate::http::wire::{Http1WireInspector, MAX_INSPECT_HEADER_BYTES, WireTaggingService};

const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const REJECT_SHED_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_CONCURRENT_SHED_TASKS: usize = 64;
/// 单条升级连接最多保留的独立任务 Waker 数量（覆盖 split 后的读/写双任务，同时防止无限累积）。
const MAX_WAKERS_PER_CONN: usize = 8;

type SharedPermitSlot = Arc<Mutex<Option<OwnedSemaphorePermit>>>;

/// 服务端连接与 `101 Upgrade` 已移交底层 I/O 的统一准入与停机协调器。
///
/// 使用单调递增 `conn_id` 索引 `HashMap`，确保长生命周期服务中升级连接的注册与 `Drop` 注销均为 O(1)，
/// 绝不随历史连接数累积陈旧 `Waker` 或配额槽位。
#[derive(Default)]
pub(crate) struct ServerIoRegistry {
    next_conn_id: AtomicU64,
    active_ios: AtomicUsize,
    shutting_down: AtomicBool,
    force_aborted: AtomicBool,
    drained_notify: Notify,
    permits: Mutex<HashMap<u64, SharedPermitSlot>>,
    wakers: Mutex<HashMap<u64, Vec<Waker>>>,
}

impl ServerIoRegistry {
    pub(crate) fn register_connection(
        self: &Arc<Self>,
        permit: OwnedSemaphorePermit,
    ) -> ConnIoLease {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        self.active_ios.fetch_add(1, Ordering::AcqRel);
        let slot = Arc::new(Mutex::new(Some(permit)));
        if let Ok(mut map) = self.permits.lock() {
            if self.is_force_aborted() {
                if let Ok(mut guard) = slot.lock() {
                    let _ = guard.take();
                }
            } else {
                map.insert(conn_id, Arc::clone(&slot));
            }
        }
        ConnIoLease {
            conn_id,
            registry: Arc::clone(self),
            permit_slot: slot,
        }
    }

    pub(crate) fn initiate_shutdown(&self) {
        let to_wake: Vec<Waker> = match self.wakers.lock() {
            Ok(mut map) => {
                self.shutting_down.store(true, Ordering::Release);
                map.drain().flat_map(|(_, ws)| ws).collect()
            }
            Err(_) => {
                self.shutting_down.store(true, Ordering::Release);
                Vec::new()
            }
        };
        for waker in to_wake {
            waker.wake();
        }
    }

    pub(crate) fn force_abort_all(&self) {
        let slots: Vec<SharedPermitSlot> = match self.permits.lock() {
            Ok(mut map) => {
                self.force_aborted.store(true, Ordering::Release);
                map.drain().map(|(_, s)| s).collect()
            }
            Err(_) => {
                self.force_aborted.store(true, Ordering::Release);
                Vec::new()
            }
        };
        for slot in slots {
            if let Ok(mut guard) = slot.lock() {
                let _ = guard.take();
            }
        }
        let to_wake: Vec<Waker> = match self.wakers.lock() {
            Ok(mut map) => {
                self.shutting_down.store(true, Ordering::Release);
                map.drain().flat_map(|(_, ws)| ws).collect()
            }
            Err(_) => Vec::new(),
        };
        for waker in to_wake {
            waker.wake();
        }
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub(crate) fn is_force_aborted(&self) -> bool {
        self.force_aborted.load(Ordering::Acquire)
    }

    pub(crate) fn register_io_waker(&self, conn_id: u64, waker: &Waker) {
        let mut old_wakers: Option<Vec<Waker>> = None;
        let mut evicted_waker: Option<Waker> = None;
        let wake_immediately = match self.wakers.lock() {
            Ok(mut map) => {
                if self.is_shutting_down() || self.is_force_aborted() {
                    old_wakers = map.remove(&conn_id);
                    true
                } else {
                    let entry = map.entry(conn_id).or_default();
                    if !entry.iter().any(|existing| existing.will_wake(waker)) {
                        if entry.len() >= MAX_WAKERS_PER_CONN {
                            evicted_waker = Some(entry.remove(0));
                        }
                        entry.push(waker.clone());
                    }
                    false
                }
            }
            Err(_) => self.is_shutting_down() || self.is_force_aborted(),
        };
        drop(old_wakers);
        drop(evicted_waker);
        if wake_immediately {
            waker.wake_by_ref();
        }
    }

    fn deregister_connection(&self, conn_id: u64) {
        let removed_permit = self
            .permits
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&conn_id));
        let removed_waker = self
            .wakers
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&conn_id));
        drop(removed_permit);
        drop(removed_waker);
    }

    #[cfg(test)]
    pub(crate) fn tracked_waker_count(&self) -> usize {
        self.wakers.lock().map_or(0, |m| m.len())
    }

    #[cfg(test)]
    pub(crate) fn tracked_permit_count(&self) -> usize {
        self.permits.lock().map_or(0, |m| m.len())
    }

    pub(crate) fn active_count(&self) -> usize {
        self.active_ios.load(Ordering::Acquire)
    }

    pub(crate) async fn wait_until_drained(&self) {
        loop {
            let notified = self.drained_notify.notified();
            tokio::pin!(notified);
            // 显式注册等待者后再读取计数，杜绝 `notify_waiters()` 在 await 前触发导致丢唤醒。
            notified.as_mut().enable();
            if self.active_ios.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

/// 绑定在 `Http1WireInspector` 内部的连接配额与停机租约，随 `101 Upgrade` 一并移交至 `Upgraded`。
pub(crate) struct ConnIoLease {
    pub(crate) conn_id: u64,
    pub(crate) registry: Arc<ServerIoRegistry>,
    permit_slot: SharedPermitSlot,
}

impl Drop for ConnIoLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.permit_slot.lock() {
            let _ = guard.take();
        }
        self.registry.deregister_connection(self.conn_id);
        if self.registry.active_ios.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.registry.drained_notify.notify_waiters();
        }
    }
}

enum ServerTarget {
    Static(KastronApp),
    #[cfg(feature = "reload")]
    Reloadable(crate::reload::ReloadableKastronService),
}

/// 基于 Hyper HTTP/1 的真实 TCP 服务封装。
///
/// 1. 在进入 `http::Uri` 截断 `#fragment` 前无损捕获 wire `request-target`；
/// 2. 强制执行有界 `max_connections`（含成功 `101 Upgrade` 移交后的活跃连接），满载快速返回 `503 + Retry-After`；
/// 3. 为写背压连接施加独立写进展超时，并在停机排空窗口统一纳管 HTTP 与已升级连接；
/// 4. 开启 `reload` feature 后可直接托管 [`crate::reload::ReloadableKastronService`] 实现真实 TCP 跨版本热发布。
pub struct KastronServer {
    listener: TcpListener,
    target: ServerTarget,
    drain_timeout: Duration,
}

impl KastronServer {
    pub fn new(listener: TcpListener, app: KastronApp) -> Self {
        install_sanitized_panic_hook();
        Self {
            listener,
            target: ServerTarget::Static(app),
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        }
    }

    #[cfg(feature = "reload")]
    pub fn new_reloadable(
        listener: TcpListener,
        service: crate::reload::ReloadableKastronService,
    ) -> Self {
        install_sanitized_panic_hook();
        Self {
            listener,
            target: ServerTarget::Reloadable(service),
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
        }
    }

    pub async fn bind(addr: SocketAddr, app: KastronApp) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self::new(listener, app))
    }

    #[cfg(feature = "reload")]
    pub async fn bind_reloadable(
        addr: SocketAddr,
        service: crate::reload::ReloadableKastronService,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self::new_reloadable(listener, service))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn stats(&self) -> RequestOutcomeStats {
        match &self.target {
            ServerTarget::Static(app) => app.stats(),
            #[cfg(feature = "reload")]
            ServerTarget::Reloadable(svc) => svc.stats(),
        }
    }

    /// 设置优雅停机排空超时上限（自动收敛至 `MAX_TIMEOUT_DURATION`）。
    ///
    /// **升级连接停机协作边界**：
    /// - 当停机信号触发时，服务端立即停止 `accept`，对 HTTP/1 连接执行 `graceful_shutdown`，
    ///   并唤醒所有已移交 `101 Upgrade` 的底层 I/O 任务使其在下一次 `poll_read`/`poll_write`/`poll_flush`/`poll_shutdown`
    ///   立即收到 `io::ErrorKind::ConnectionAborted`；
    /// - 若 `drain_timeout` 到期仍有未退出的 HTTP 任务或未释放的 `Upgraded` 句柄，`force_abort_all` 会立即中止
    ///   `JoinSet` 中残留的 HTTP 任务、回收全部连接准入信号量许可并清空内部 `Waker`/许可表（零注册表残留）；
    ///   由业务自行 spawn 且长期静默不轮询 `Upgraded` 的独立任务需协作响应停机信号或在下次轮询收到 `ConnectionAborted` 后丢弃句柄以关闭底层套接字。
    pub fn drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout.min(MAX_TIMEOUT_DURATION);
        self
    }

    pub async fn run(self) -> io::Result<()> {
        self.run_with_graceful_shutdown(pending::<()>()).await
    }

    pub async fn run_with_graceful_shutdown<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        let Self {
            listener,
            target,
            drain_timeout,
        } = self;

        match target {
            ServerTarget::Static(app) => {
                let header_read_timeout = app.config().header_read_timeout;
                let write_stall_timeout = app.config().stream_idle_timeout;
                let service = app.into_service();
                let conn_semaphore = Arc::clone(&service.runtime.conn_semaphore);
                let telemetry = Arc::clone(&service.runtime.telemetry);
                run_http1_loop(
                    listener,
                    service,
                    conn_semaphore,
                    telemetry,
                    drain_timeout,
                    move || (header_read_timeout, write_stall_timeout),
                    shutdown,
                )
                .await
            }
            #[cfg(feature = "reload")]
            ServerTarget::Reloadable(service) => {
                let conn_semaphore = Arc::clone(service.conn_semaphore());
                let telemetry = Arc::clone(service.server_telemetry());
                let timeout_svc = service.clone();
                run_http1_loop(
                    listener,
                    service,
                    conn_semaphore,
                    telemetry,
                    drain_timeout,
                    move || {
                        let snap = timeout_svc.current_snapshot();
                        let cfg = snap.config();
                        (cfg.header_read_timeout, cfg.stream_idle_timeout)
                    },
                    shutdown,
                )
                .await
            }
        }
    }
}

async fn run_http1_loop<S, ResBody, T, F>(
    listener: TcpListener,
    service: S,
    conn_semaphore: Arc<Semaphore>,
    telemetry: Arc<RuntimeTelemetry>,
    drain_timeout: Duration,
    mut read_conn_timeouts: T,
    shutdown: F,
) -> io::Result<()>
where
    S: Service<Request<Incoming>, Response = Response<ResBody>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    ResBody: http_body::Body<Data = bytes::Bytes> + Send + 'static,
    ResBody::Error: std::error::Error + Send + Sync + 'static,
    T: FnMut() -> (Duration, Duration),
    F: Future<Output = ()> + Send,
{
    let reject_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_SHED_TASKS));
    let io_registry = Arc::new(ServerIoRegistry::default());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut connections: JoinSet<Result<(), ()>> = JoinSet::new();

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;

            _ = &mut shutdown => {
                io_registry.initiate_shutdown();
                let _ = shutdown_tx.send(true);
                break;
            }

            Some(joined) = connections.join_next(), if !connections.is_empty() => {
                record_joined_conn_outcome(joined, &telemetry);
            }

            accept_res = listener.accept() => {
                let (stream, peer_addr) = match accept_res {
                    Ok(pair) => pair,
                    Err(err) => {
                        if is_transient_accept_error(&err) {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                        return Err(err);
                    }
                };

                let _ = stream.set_nodelay(true);

                let Ok(conn_permit) = conn_semaphore.clone().try_acquire_owned() else {
                    if let Ok(shed_permit) = reject_semaphore.clone().try_acquire_owned() {
                        let telem = Arc::clone(&telemetry);
                        connections.spawn(async move {
                            let _shed_permit = shed_permit;
                            shed_overloaded_connection(stream, telem).await
                        });
                    } else {
                        drop(stream);
                    }
                    continue;
                };

                let (header_read_timeout, write_stall_timeout) = read_conn_timeouts();
                let conn_lease = io_registry.register_connection(conn_permit);
                let wire_queue = Arc::new(Mutex::new(VecDeque::with_capacity(2)));
                let conn_signal = Arc::new(ConnInFlightSignal::default());
                let inspector_io = Http1WireInspector::new(
                    TokioIo::new(stream),
                    Arc::clone(&wire_queue),
                    Arc::clone(&conn_signal),
                    conn_lease,
                    write_stall_timeout,
                );
                let tagged_svc = WireTaggingService {
                    inner: service.clone(),
                    wire_queue,
                    conn_signal,
                    peer_addr,
                };
                let hyper_svc = TowerToHyperService::new(tagged_svc);
                let mut conn_shutdown = shutdown_rx.clone();

                connections.spawn(async move {
                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(Some(header_read_timeout))
                        .max_header_size(MAX_INSPECT_HEADER_BYTES)
                        .max_buf_size(MAX_INSPECT_HEADER_BYTES)
                        .keep_alive(true);

                    let conn = builder.serve_connection(inspector_io, hyper_svc).with_upgrades();
                    tokio::pin!(conn);

                    loop {
                        tokio::select! {
                            res = conn.as_mut() => {
                                return res.map_err(|_| ());
                            }
                            changed = conn_shutdown.changed() => {
                                if changed.is_err() || *conn_shutdown.borrow() {
                                    conn.as_mut().graceful_shutdown();
                                    return conn.await.map_err(|_| ());
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    drop(listener);

    let drain_all = async {
        while let Some(joined) = connections.join_next().await {
            record_joined_conn_outcome(joined, &telemetry);
        }
        io_registry.wait_until_drained().await;
    };

    if tokio::time::timeout(drain_timeout, drain_all)
        .await
        .is_err()
    {
        io_registry.force_abort_all();
        connections.abort_all();
        let mut aborted_any = false;
        while let Some(joined) = connections.join_next().await {
            aborted_any = true;
            record_joined_conn_outcome(joined, &telemetry);
        }
        if !aborted_any && io_registry.active_count() > 0 {
            telemetry.record_connection_error();
        }
    }

    Ok(())
}

fn record_joined_conn_outcome(
    joined: Result<Result<(), ()>, tokio::task::JoinError>,
    telemetry: &RuntimeTelemetry,
) {
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(())) | Err(_) => {
            telemetry.record_connection_error();
        }
    }
}

#[derive(Clone)]
struct OverloadRejectService {
    telemetry: Arc<RuntimeTelemetry>,
}

impl Service<Request<Incoming>> for OverloadRejectService {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Incoming>) -> Self::Future {
        let telemetry = Arc::clone(&self.telemetry);
        let method = req.method().clone();
        Box::pin(async move {
            let req_id = RequestId::generate();
            let placeholder =
                KastronError::service_unavailable("maximum active connections reached")
                    .with_retry_after(HeaderValue::from_static("1"))
                    .into_response();
            // 准入过载路径固定使用零阻塞内置默认渲染器。
            let mut rendered = finalize_response(
                placeholder,
                &DefaultJsonErrorRenderer,
                &method,
                Some(&req_id),
                None,
            );
            rendered
                .headers_mut()
                .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
            telemetry.record_completed();
            Ok(rendered)
        })
    }
}

async fn shed_overloaded_connection(
    stream: TcpStream,
    telemetry: Arc<RuntimeTelemetry>,
) -> Result<(), ()> {
    let io = TokioIo::new(stream);
    let svc = TowerToHyperService::new(OverloadRejectService { telemetry });
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Some(REJECT_SHED_TIMEOUT))
        .max_header_size(MAX_INSPECT_HEADER_BYTES)
        .max_buf_size(MAX_INSPECT_HEADER_BYTES)
        .keep_alive(false);

    let conn = builder.serve_connection(io, svc);
    match tokio::time::timeout(REJECT_SHED_TIMEOUT, conn).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

/// 便捷启动入口：在给定 `TcpListener` 上运行 `KastronApp`。
pub async fn serve(listener: TcpListener, app: KastronApp) -> io::Result<()> {
    KastronServer::new(listener, app).run().await
}

/// 便捷启动入口：在给定 `TcpListener` 上运行支持零停机热发布的 [`crate::reload::ReloadableKastronService`]。
#[cfg(feature = "reload")]
pub async fn serve_reloadable(
    listener: TcpListener,
    service: crate::reload::ReloadableKastronService,
) -> io::Result<()> {
    KastronServer::new_reloadable(listener, service).run().await
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

#[allow(dead_code)]
fn _assert_incoming_body_bounds(app: &mut KastronApp, req: http::Request<Incoming>) {
    drop(tower_service::Service::call(app, req));
}
