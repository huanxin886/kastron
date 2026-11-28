use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::config::{ClusterTransportConfig, HARD_MAX_STREAMS, validate_identifier};
use crate::directory::SessionId;
use crate::error::{ClusterError, ClusterResult};
use crate::identity::WorkerTlsConfig;
use crate::protocol::{CloseReason, RouteBinding, SupportMatrix, TunnelCaller, TunnelCancelReason};

/// Worker 业务处理器 dyn-safe 异步返回类型。
pub type WorkerHandlerFuture<'a> = Pin<Box<dyn Future<Output = WorkerTunnelResponse> + Send + 'a>>;

/// 零入站 Worker 客户端配置。
///
/// Worker 严禁绑定任何入站监听端口，仅主动出站分别连接 Master 的控制地址（ALPN `kastron-ctrl/1`）
/// 与业务地址（ALPN `kastron-data/1`）。
#[derive(Clone, Debug)]
pub struct WorkerClusterConfig {
    pub master_control_addr: SocketAddr,
    pub master_data_addr: SocketAddr,
    pub tls: WorkerTlsConfig,
    pub node_id: String,
    pub route_version: u64,
    pub routes: Vec<RouteBinding>,
    pub transport: ClusterTransportConfig,
    pub support_matrix: SupportMatrix,
    pub max_concurrent_requests: usize,
    /// 收到 `CloseReason::CertRevoked` 时是否停止重连；默认 `false`（按指数退避重试，支持热轮换新证后自动恢复）。
    pub stop_on_revoked: bool,
}

impl WorkerClusterConfig {
    pub fn new(
        master_control_addr: SocketAddr,
        master_data_addr: SocketAddr,
        tls: WorkerTlsConfig,
        node_id: impl Into<String>,
    ) -> Self {
        let transport = ClusterTransportConfig::default();
        let max_concurrent_requests = transport.data.max_num_streams;
        Self {
            master_control_addr,
            master_data_addr,
            tls,
            node_id: node_id.into(),
            route_version: 1,
            routes: Vec::new(),
            transport,
            support_matrix: SupportMatrix::v1_frozen(),
            max_concurrent_requests,
            stop_on_revoked: false,
        }
    }

    pub fn with_route_version(mut self, version: u64) -> Self {
        self.route_version = version;
        self
    }

    pub fn with_routes(mut self, routes: Vec<RouteBinding>) -> Self {
        self.routes = routes;
        self
    }

    pub fn with_transport(mut self, transport: ClusterTransportConfig) -> Self {
        self.max_concurrent_requests = self
            .max_concurrent_requests
            .min(transport.data.max_num_streams)
            .max(1);
        self.transport = transport;
        self
    }

    pub fn with_support_matrix(mut self, support_matrix: SupportMatrix) -> Self {
        self.support_matrix = support_matrix;
        self
    }

    pub fn with_max_concurrent_requests(mut self, max_concurrent: usize) -> Self {
        self.max_concurrent_requests = max_concurrent;
        self
    }

    pub fn with_stop_on_revoked(mut self, stop: bool) -> Self {
        self.stop_on_revoked = stop;
        self
    }

    pub fn validate(&self) -> ClusterResult<()> {
        validate_identifier(&self.node_id, "node_id")?;
        self.transport.validate()?;
        if self.max_concurrent_requests == 0 || self.max_concurrent_requests > HARD_MAX_STREAMS {
            return Err(ClusterError::InvalidConfig(format!(
                "max_concurrent_requests must be within 1..={HARD_MAX_STREAMS}"
            )));
        }
        for route in &self.routes {
            if !route.prefix.starts_with('/') || route.prefix.contains("..") {
                return Err(ClusterError::InvalidConfig(format!(
                    "invalid worker route prefix `{}`",
                    route.prefix
                )));
            }
        }
        Ok(())
    }
}

/// 传递给 [`WorkerHandler`] 的单次请求取消信号与剩余截止时间上下文。
#[derive(Clone, Debug)]
pub struct WorkerRequestContext {
    request_id: u64,
    session_id: SessionId,
    caller: Option<TunnelCaller>,
    deadline: Instant,
    idempotent: bool,
    cancel_rx: watch::Receiver<Option<TunnelCancelReason>>,
}

impl WorkerRequestContext {
    pub(crate) fn new(
        request_id: u64,
        session_id: SessionId,
        caller: Option<TunnelCaller>,
        deadline: Instant,
        idempotent: bool,
        cancel_rx: watch::Receiver<Option<TunnelCancelReason>>,
    ) -> Self {
        Self {
            request_id,
            session_id,
            caller,
            deadline,
            idempotent,
            cancel_rx,
        }
    }

    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn caller(&self) -> Option<&TunnelCaller> {
        self.caller.as_ref()
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn remaining_timeout(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn idempotent(&self) -> bool {
        self.idempotent
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_rx.borrow().is_some()
    }

    pub fn cancel_reason(&self) -> Option<TunnelCancelReason> {
        *self.cancel_rx.borrow()
    }

    /// 异步等待本次请求被 Master 取消、超过剩余截止时间或所属会话断开。
    pub async fn cancelled(&mut self) -> TunnelCancelReason {
        if let Some(reason) = *self.cancel_rx.borrow() {
            return reason;
        }
        loop {
            if self.cancel_rx.changed().await.is_err() {
                return TunnelCancelReason::MasterShutdown;
            }
            if let Some(reason) = *self.cancel_rx.borrow() {
                return reason;
            }
        }
    }
}

/// Worker 业务处理器收到的强类型隧道请求。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerTunnelRequest {
    pub request_id: u64,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub caller: Option<TunnelCaller>,
    pub deadline_ms: u64,
    pub idempotent: bool,
}

/// Worker 业务处理器返回的 L1 有限隧道响应。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerTunnelResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl WorkerTunnelResponse {
    pub fn ok(body: impl Into<Bytes>) -> Self {
        Self::with_status(200, body)
    }

    pub fn with_status(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// Worker 本地业务处理器 trait（严格 dyn-safe、`Send + Sync + 'static`）。
pub trait WorkerHandler: Send + Sync + 'static {
    fn handle(
        &self,
        ctx: WorkerRequestContext,
        req: WorkerTunnelRequest,
    ) -> WorkerHandlerFuture<'_>;
}

/// Worker 客户端当前生命周期状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkerState {
    Connecting,
    Active,
    Draining,
    Reconnecting,
    Revoked,
    Stopped,
}

/// Worker 客户端只读运行态指标快照。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerStats {
    pub state: WorkerState,
    pub current_session_id: Option<SessionId>,
    pub connect_attempts: u64,
    pub sessions_activated: u64,
    pub heartbeats_sent: u64,
    pub heartbeat_acks: u64,
    pub requests_handled: u64,
    pub requests_cancelled: u64,
    pub active_inflight: usize,
    pub last_close_reason: Option<CloseReason>,
    pub tls_cert_generation: u64,
}
