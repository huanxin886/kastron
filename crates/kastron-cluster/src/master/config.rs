use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;

use crate::config::{
    ClusterTransportConfig, DEFAULT_MAX_BODY_BYTES, HARD_MAX_BODY_BYTES, validate_identifier,
};
use crate::directory::{ClusterRevocationHub, DirectoryConfig, RouteAuthorizationPolicy};
use crate::error::{ClusterError, ClusterResult};
use crate::identity::MasterTlsConfig;
use crate::protocol::{RequestHeaderPolicy, ResponseHeaderPolicy, SupportMatrix};

/// 跨热发布代际可复用的稳定物理双通道监听器（支持固定端口零中断热发布交接，Medium #2）。
#[derive(Clone, Debug)]
pub struct SharedClusterListeners {
    control_listener: Arc<TcpListener>,
    data_listener: Arc<TcpListener>,
    control_addr: SocketAddr,
    data_addr: SocketAddr,
}

impl SharedClusterListeners {
    /// 预先绑定物理独立的控制监听地址与业务监听地址（支持固定端口或 `127.0.0.1:0` 动态端口）。
    pub async fn bind(
        control_listen_addr: SocketAddr,
        data_listen_addr: SocketAddr,
    ) -> ClusterResult<Self> {
        let control_listener = TcpListener::bind(control_listen_addr).await?;
        let control_addr = control_listener.local_addr()?;
        let data_listener = TcpListener::bind(data_listen_addr).await?;
        let data_addr = data_listener.local_addr()?;
        Ok(Self {
            control_listener: Arc::new(control_listener),
            data_listener: Arc::new(data_listener),
            control_addr,
            data_addr,
        })
    }

    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    pub fn data_addr(&self) -> SocketAddr {
        self.data_addr
    }

    pub(crate) fn control_listener(&self) -> Arc<TcpListener> {
        Arc::clone(&self.control_listener)
    }

    pub(crate) fn data_listener(&self) -> Arc<TcpListener> {
        Arc::clone(&self.data_listener)
    }
}

/// Master 集群网关配置。
///
/// 控制面与业务面分别绑定独立的 TLS-TCP 监听地址并配物理隔离的接入并发信号量（H7），
/// 支持注入跨热发布代际共享的 [`ClusterRevocationHub`] 与 [`SharedClusterListeners`]。
#[derive(Clone, Debug)]
pub struct MasterClusterConfig {
    pub control_listen_addr: SocketAddr,
    pub data_listen_addr: SocketAddr,
    pub tls: MasterTlsConfig,
    pub transport: ClusterTransportConfig,
    pub directory: DirectoryConfig,
    pub support_matrix: SupportMatrix,
    pub control_accept_permits: usize,
    pub data_accept_permits: usize,
    pub max_total_inflight_requests: usize,
    pub reap_interval: Duration,
    pub revocation_hub: Option<ClusterRevocationHub>,
    pub shared_listeners: Option<SharedClusterListeners>,
}

impl MasterClusterConfig {
    pub fn new(
        control_listen_addr: SocketAddr,
        data_listen_addr: SocketAddr,
        tls: MasterTlsConfig,
    ) -> Self {
        let transport = ClusterTransportConfig::default();
        let directory = DirectoryConfig {
            pending_pair_timeout: transport.handshake_timeout,
            lease_ttl: transport.lease_ttl,
            ..DirectoryConfig::default()
        };
        Self {
            control_listen_addr,
            data_listen_addr,
            tls,
            transport,
            directory,
            support_matrix: SupportMatrix::v1_frozen(),
            control_accept_permits: 128,
            data_accept_permits: 256,
            max_total_inflight_requests: 512,
            reap_interval: Duration::from_secs(1),
            revocation_hub: None,
            shared_listeners: None,
        }
    }

    pub fn with_transport(mut self, transport: ClusterTransportConfig) -> Self {
        self.directory.pending_pair_timeout = transport.handshake_timeout;
        self.directory.lease_ttl = transport.lease_ttl;
        self.transport = transport;
        self
    }

    pub fn with_directory(mut self, directory: DirectoryConfig) -> Self {
        self.directory = directory;
        self
    }

    pub fn with_route_policy(mut self, policy: RouteAuthorizationPolicy) -> Self {
        self.directory.route_policy = policy;
        self
    }

    pub fn with_support_matrix(mut self, support_matrix: SupportMatrix) -> Self {
        self.support_matrix = support_matrix;
        self
    }

    pub fn with_control_accept_permits(mut self, permits: usize) -> Self {
        self.control_accept_permits = permits;
        self
    }

    pub fn with_data_accept_permits(mut self, permits: usize) -> Self {
        self.data_accept_permits = permits;
        self
    }

    pub fn with_max_total_inflight_requests(mut self, max_inflight: usize) -> Self {
        self.max_total_inflight_requests = max_inflight;
        self
    }

    pub fn with_reap_interval(mut self, interval: Duration) -> Self {
        self.reap_interval = interval;
        self
    }

    /// 绑定跨热发布代际唯一吊销中心（Critical #1）。
    pub fn with_revocation_hub(mut self, hub: ClusterRevocationHub) -> Self {
        self.revocation_hub = Some(hub);
        self
    }

    /// 绑定跨代共享稳定监听器以实现固定端口平滑热发布（Medium #2）。
    pub fn with_shared_listeners(mut self, listeners: SharedClusterListeners) -> Self {
        self.control_listen_addr = listeners.control_addr();
        self.data_listen_addr = listeners.data_addr();
        self.shared_listeners = Some(listeners);
        self
    }

    pub fn validate(&self) -> ClusterResult<()> {
        let _ = self.tls.resolved_environment()?;
        self.transport.validate()?;
        self.directory.validate()?;
        if self.control_accept_permits == 0 || self.control_accept_permits > 4096 {
            return Err(ClusterError::InvalidConfig(
                "control_accept_permits must be within 1..=4096".to_string(),
            ));
        }
        if self.data_accept_permits == 0 || self.data_accept_permits > 4096 {
            return Err(ClusterError::InvalidConfig(
                "data_accept_permits must be within 1..=4096".to_string(),
            ));
        }
        if self.max_total_inflight_requests == 0 || self.max_total_inflight_requests > 65536 {
            return Err(ClusterError::InvalidConfig(
                "max_total_inflight_requests must be within 1..=65536".to_string(),
            ));
        }
        if self.reap_interval.is_zero() {
            return Err(ClusterError::InvalidConfig(
                "reap_interval must be non-zero".to_string(),
            ));
        }
        Ok(())
    }
}

/// 挂入 Kastron 路由器的单个集群反向代理端点配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterRouteConfig {
    /// 可选固定目标节点；为 `None` 时按目录路由表与主机实测健康度动态挑选。
    pub target_node: Option<String>,
    /// 可选剥离的外部路径前缀（例如将 `/cluster/orders` 转为 `/orders` 转发给 Worker）。
    pub path_prefix_strip: Option<String>,
    /// 该路由允许的最大请求体字节数（运行时与 `RawRequest::effective_hard_limit()` 和集群帧预算取最小值）。
    pub max_body_bytes: usize,
    /// 可选单路由超时覆盖；为 `None` 时继承 `MasterClusterConfig.transport.default_request_timeout`。
    pub request_timeout: Option<Duration>,
    /// 判定请求具有 HTTP 幂等语义的方法集合（仅作元数据透传，Master 绝不自动重试已发往网络的请求）。
    pub idempotent_methods: Vec<String>,
    /// 请求方向头清洗策略（默认严格剥离 `authorization`/`cookie`/`x-api-key` 等入口敏感凭据）。
    pub request_headers: RequestHeaderPolicy,
    /// 响应方向头清洗策略（默认剥离 `content-length`/`transfer-encoding`/`trailer` 且不放行 `set-cookie`）。
    pub response_headers: ResponseHeaderPolicy,
}

impl Default for ClusterRouteConfig {
    fn default() -> Self {
        Self {
            target_node: None,
            path_prefix_strip: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: None,
            idempotent_methods: vec![
                "GET".to_string(),
                "HEAD".to_string(),
                "OPTIONS".to_string(),
                "PUT".to_string(),
                "DELETE".to_string(),
            ],
            request_headers: RequestHeaderPolicy::strict(),
            response_headers: ResponseHeaderPolicy::strict(),
        }
    }
}

impl ClusterRouteConfig {
    pub fn with_target_node(mut self, node_id: impl Into<String>) -> Self {
        self.target_node = Some(node_id.into());
        self
    }

    pub fn with_path_prefix_strip(mut self, prefix: impl Into<String>) -> Self {
        self.path_prefix_strip = Some(prefix.into());
        self
    }

    pub fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes.min(HARD_MAX_BODY_BYTES);
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    pub fn with_request_header_policy(mut self, policy: RequestHeaderPolicy) -> Self {
        self.request_headers = policy;
        self
    }

    pub fn with_response_header_policy(mut self, policy: ResponseHeaderPolicy) -> Self {
        self.response_headers = policy;
        self
    }

    pub fn with_allow_response_set_cookie(mut self, allow: bool) -> Self {
        self.response_headers = self.response_headers.with_allow_set_cookie(allow);
        self
    }

    pub fn validate(&self) -> ClusterResult<()> {
        if let Some(node) = &self.target_node {
            validate_identifier(node, "target_node")?;
        }
        if let Some(prefix) = &self.path_prefix_strip {
            if !prefix.starts_with('/') || prefix.contains("..") {
                return Err(ClusterError::InvalidConfig(format!(
                    "invalid path_prefix_strip `{prefix}`"
                )));
            }
        }
        if self.max_body_bytes > HARD_MAX_BODY_BYTES {
            return Err(ClusterError::InvalidConfig(format!(
                "max_body_bytes exceeds HARD_MAX_BODY_BYTES ({HARD_MAX_BODY_BYTES})"
            )));
        }
        if let Some(t) = self.request_timeout {
            if t.is_zero() {
                return Err(ClusterError::InvalidConfig(
                    "request_timeout must be non-zero".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn is_idempotent(&self, method: &str) -> bool {
        self.idempotent_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
    }

    pub(crate) fn rewrite_path(&self, raw_path: &str) -> String {
        let Some(prefix) = &self.path_prefix_strip else {
            return raw_path.to_string();
        };
        let normalized = prefix.trim_end_matches('/');
        if normalized.is_empty() {
            return raw_path.to_string();
        }
        if let Some(rest) = raw_path.strip_prefix(normalized) {
            if rest.is_empty() {
                return "/".to_string();
            }
            if rest.starts_with('/') {
                return rest.to_string();
            }
        }
        raw_path.to_string()
    }
}
