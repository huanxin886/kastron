use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use std::task::{Context, Poll};

use arc_swap::ArcSwap;
use axum::body::Body;
use bytes::Bytes;
use http::{Request, Response};
use http_body::Body as HttpBody;
use tokio::sync::Semaphore;
use tower_service::Service;

use crate::core::types::{RequestOutcomeStats, RuntimeTelemetry};
use crate::http::body::KastronResponseBody;
use crate::http::edge::admission::AdmissionController;
use crate::http::edge::{EdgeServiceFuture, call_edge_with_lease, call_shutting_down_response};
use crate::reload::lease::SnapshotLease;
use crate::reload::snapshot::{RuntimeSnapshot, SnapshotVersion};

/// 外层稳定的无锁热发布 HTTP 服务。
///
/// 逐请求从 `ArcSwap<RuntimeSnapshot>` 无锁读取不可变快照并立即签发 [`SnapshotLease`]，
/// 通过内部 `oneshot` 派发杜绝跨请求 `poll_ready` 死锁；租约随连接层写路径或 `KastronResponseBody`
/// 一直延续到响应确认写出、流结束或升级连接关闭。
#[derive(Clone)]
pub struct ReloadableKastronService {
    current: Arc<ArcSwap<RuntimeSnapshot>>,
    admission: Arc<AdmissionController>,
    conn_semaphore: Arc<Semaphore>,
    server_telemetry: Arc<RuntimeTelemetry>,
}

impl fmt::Debug for ReloadableKastronService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.current.load();
        f.debug_struct("ReloadableKastronService")
            .field("current_version", &snap.version())
            .field("active_leases", &snap.active_leases())
            .field(
                "available_concurrency_permits",
                &self.admission.available_global_permits(),
            )
            .field(
                "available_connection_permits",
                &self.conn_semaphore.available_permits(),
            )
            .finish()
    }
}

impl ReloadableKastronService {
    pub(crate) fn new(
        current: Arc<ArcSwap<RuntimeSnapshot>>,
        admission: Arc<AdmissionController>,
        conn_semaphore: Arc<Semaphore>,
        server_telemetry: Arc<RuntimeTelemetry>,
    ) -> Self {
        Self {
            current,
            admission,
            conn_semaphore,
            server_telemetry,
        }
    }

    pub fn current_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.current.load_full()
    }

    pub fn current_version(&self) -> SnapshotVersion {
        self.current.load().version()
    }

    pub fn active_leases(&self) -> usize {
        self.current.load().active_leases()
    }

    pub fn available_concurrency_permits(&self) -> usize {
        self.admission.available_global_permits()
    }

    pub fn available_connection_permits(&self) -> usize {
        self.conn_semaphore.available_permits()
    }

    /// 返回跨版本累计的共享服务端统计（包含连接层错误与过载响应，热发布切换不重置）。
    pub fn stats(&self) -> RequestOutcomeStats {
        self.server_telemetry.snapshot()
    }

    /// 返回当前活跃快照版本内的局部请求统计。
    pub fn current_snapshot_stats(&self) -> RequestOutcomeStats {
        self.current.load().stats()
    }

    pub(crate) fn conn_semaphore(&self) -> &Arc<Semaphore> {
        &self.conn_semaphore
    }

    pub(crate) fn server_telemetry(&self) -> &Arc<RuntimeTelemetry> {
        &self.server_telemetry
    }
}

impl<B> Service<Request<B>> for ReloadableKastronService
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: fmt::Display + Send + Sync + 'static,
{
    type Response = Response<KastronResponseBody<Body, SnapshotLease>>;
    type Error = Infallible;
    type Future = EdgeServiceFuture<SnapshotLease>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // 严禁在 `poll_ready` 阶段提前锁定快照或信号量，杜绝跨请求流水线与并发死锁。
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        loop {
            let snapshot = self.current.load_full();
            if let Some(lease) = snapshot.try_acquire_lease() {
                let drain_signal = snapshot.drain_signal();
                let runtime = snapshot.edge_runtime();
                return call_edge_with_lease(runtime, req, lease, Some(drain_signal));
            }
            // 快照已置 `RETIRED_BIT`：若 `current` 已切到新版本则无锁重试；
            // 若版本未变说明发布器正在执行 `shutdown()`，直接短路返回确定性 `503`。
            let latest = self.current.load();
            if latest.version() != snapshot.version() {
                continue;
            }
            return call_shutting_down_response(
                snapshot.edge_runtime(),
                req,
                SnapshotLease::noop(),
            );
        }
    }
}
