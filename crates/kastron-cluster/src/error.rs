use std::fmt;
use std::time::Duration;

use http::{HeaderValue, StatusCode};
use kastron::KastronError;

use crate::protocol::TunnelCancelReason;

pub type ClusterResult<T> = Result<T, ClusterError>;

/// HTTP 响应提交阶段，用于区分错误发生时是否仍可向外部客户端返回结构化错误响应。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponsePhase {
    /// 尚未向外部 HTTP 客户端提交响应状态行与响应头，可安全返回脱敏后的 [`KastronError`]。
    BeforeHeadersCommitted,
    /// 响应头已提交给外部 HTTP 客户端，严禁追加或拼写错误 JSON 体破坏协议帧边界。
    AfterHeadersCommitted,
}

/// 响应头提交后发生集群错误时网关应执行的连接级/流级收尾动作。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostCommitAction {
    /// 仅中止当前业务流（适用于单请求超时、取消或负载超限）。
    AbortStream,
    /// 关闭底层连接并触发会话重置（适用于协议损坏、证书吊销或传输层 I/O 异常）。
    CloseConnection,
}

/// 按响应提交阶段区分后的对外故障处置动作。
#[derive(Clone, Debug)]
pub enum ClusterFailureAction {
    Respond(KastronError),
    PostCommit(PostCommitAction),
}

/// `kastron-cluster` 统一结构化错误。
///
/// 内部保留足够排障上下文供审计日志使用，对外经 [`Self::into_kastron_error`] 转换时强制脱敏，
/// 严禁泄露节点标识、证书指纹、内网地址、会话 ID 或原始操作系统错误。
#[derive(Debug)]
pub enum ClusterError {
    InvalidConfig(String),
    TlsConfig(String),
    TlsHandshake(String),
    AlpnMismatch {
        expected: String,
        actual: Option<String>,
    },
    IdentityInvalid(String),
    IdentityMismatch {
        declared: String,
        authenticated: String,
    },
    CertificateRevoked {
        reason: String,
    },
    InvalidMagic,
    UnsupportedVersion {
        found: u16,
        expected: u16,
    },
    ProtocolViolation(String),
    UnsupportedProtocol {
        kind: &'static str,
        status: u16,
        detail: String,
    },
    FrameTooLarge {
        size: usize,
        max: usize,
    },
    TooManyHeaders {
        count: usize,
        max: usize,
    },
    HeadersTooLarge {
        size: usize,
        max: usize,
    },
    BodyTooLarge {
        size: usize,
        max: usize,
    },
    /// 上游 Worker 返回的响应帧/头/体超限，对外归类为 `502 Bad Gateway` 而非客户端 `413`。
    UpstreamResponseTooLarge {
        kind: &'static str,
        size: usize,
        max: usize,
    },
    Timeout {
        operation: &'static str,
        timeout: Duration,
    },
    Cancelled {
        request_id: u64,
        reason: TunnelCancelReason,
    },
    Overloaded {
        retry_after: Option<Duration>,
    },
    NodeUnavailable {
        retry_after: Option<Duration>,
        reason: String,
    },
    RouteNotFound {
        path: String,
    },
    StreamOpenFailed(String),
    ConnectionClosed,
    UnexpectedEof,
    Io(std::io::Error),
}

impl ClusterError {
    /// 将集群内部错误映射为对外严格脱敏的 [`KastronError`]。
    ///
    /// - 静态配置/TLS 初始化错误 -> `500 Internal Server Error`
    /// - 协议支持矩阵拒绝 -> `501 Not Implemented` 或 `426 Upgrade Required`
    /// - 帧/头/体预算超限 -> `413 Payload Too Large`
    /// - 过载/节点不可用 -> `503 Service Unavailable`（必带向上取整 `Retry-After` 秒数）
    /// - 超时/取消 -> `504 Gateway Timeout`
    /// - 路由未命中 -> `404 Not Found`
    /// - 其余传输/握手/证书/协议故障 -> `502 Bad Gateway`
    pub fn into_kastron_error(&self) -> KastronError {
        match self {
            Self::InvalidConfig(_) | Self::TlsConfig(_) => {
                KastronError::internal("cluster gateway misconfigured")
                    .with_code("cluster_misconfigured")
            }
            Self::UnsupportedProtocol { status, .. } => {
                let code_status = if *status == StatusCode::UPGRADE_REQUIRED.as_u16() {
                    StatusCode::UPGRADE_REQUIRED
                } else {
                    StatusCode::NOT_IMPLEMENTED
                };
                let code = if code_status == StatusCode::UPGRADE_REQUIRED {
                    "cluster_upgrade_required"
                } else {
                    "cluster_protocol_unsupported"
                };
                KastronError::new(
                    code_status,
                    code,
                    "requested protocol feature is not supported by cluster gateway",
                )
            }
            Self::FrameTooLarge { .. }
            | Self::TooManyHeaders { .. }
            | Self::HeadersTooLarge { .. }
            | Self::BodyTooLarge { .. } => {
                KastronError::payload_too_large("cluster payload limit exceeded")
                    .with_code("cluster_payload_too_large")
            }
            Self::UpstreamResponseTooLarge { .. } => KastronError::new(
                StatusCode::BAD_GATEWAY,
                "cluster_upstream_response_too_large",
                "cluster upstream response exceeded limit",
            ),
            Self::Timeout { .. } | Self::Cancelled { .. } => {
                KastronError::gateway_timeout("cluster upstream request timed out")
                    .with_code("cluster_gateway_timeout")
            }
            Self::Overloaded { retry_after } => {
                let wait = retry_after.unwrap_or_else(|| Duration::from_secs(1));
                KastronError::service_unavailable("cluster gateway overloaded")
                    .with_code("cluster_overloaded")
                    .with_retry_after(duration_to_retry_after(wait))
            }
            Self::NodeUnavailable { retry_after, .. } => {
                let wait = retry_after.unwrap_or_else(|| Duration::from_secs(1));
                KastronError::service_unavailable("cluster backend temporarily unavailable")
                    .with_code("cluster_node_unavailable")
                    .with_retry_after(duration_to_retry_after(wait))
            }
            Self::RouteNotFound { .. } => KastronError::not_found("cluster route not found")
                .with_code("cluster_route_not_found"),
            Self::TlsHandshake(_)
            | Self::AlpnMismatch { .. }
            | Self::IdentityInvalid(_)
            | Self::IdentityMismatch { .. }
            | Self::CertificateRevoked { .. }
            | Self::InvalidMagic
            | Self::UnsupportedVersion { .. }
            | Self::ProtocolViolation(_)
            | Self::StreamOpenFailed(_)
            | Self::ConnectionClosed
            | Self::UnexpectedEof
            | Self::Io(_) => KastronError::new(
                StatusCode::BAD_GATEWAY,
                "cluster_bad_gateway",
                "cluster upstream failed",
            ),
        }
    }

    /// 按响应头是否已提交决定对外返回错误或执行流/连接级中断动作。
    pub fn into_failure_action(&self, phase: ResponsePhase) -> ClusterFailureAction {
        match phase {
            ResponsePhase::BeforeHeadersCommitted => {
                ClusterFailureAction::Respond(self.into_kastron_error())
            }
            ResponsePhase::AfterHeadersCommitted => {
                let action = match self {
                    Self::Timeout { .. }
                    | Self::Cancelled { .. }
                    | Self::BodyTooLarge { .. }
                    | Self::UpstreamResponseTooLarge { .. }
                    | Self::FrameTooLarge { .. }
                    | Self::TooManyHeaders { .. }
                    | Self::HeadersTooLarge { .. }
                    | Self::Overloaded { .. } => PostCommitAction::AbortStream,
                    _ => PostCommitAction::CloseConnection,
                };
                ClusterFailureAction::PostCommit(action)
            }
        }
    }
}

impl From<ClusterError> for KastronError {
    fn from(value: ClusterError) -> Self {
        value.into_kastron_error()
    }
}

impl From<std::io::Error> for ClusterError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::UnexpectedEof => Self::UnexpectedEof,
            std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted => Self::ConnectionClosed,
            _ => Self::Io(err),
        }
    }
}

impl fmt::Display for ClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid cluster config: {msg}"),
            Self::TlsConfig(msg) => write!(f, "cluster tls config error: {msg}"),
            Self::TlsHandshake(msg) => write!(f, "cluster tls handshake failed: {msg}"),
            Self::AlpnMismatch { expected, actual } => match actual {
                Some(got) => write!(
                    f,
                    "cluster alpn mismatch: expected `{expected}`, got `{got}`"
                ),
                None => write!(f, "cluster alpn missing: expected `{expected}`"),
            },
            Self::IdentityInvalid(msg) => write!(f, "invalid peer certificate identity: {msg}"),
            Self::IdentityMismatch {
                declared,
                authenticated,
            } => write!(
                f,
                "declared node_id `{declared}` does not match certificate identity `{authenticated}`"
            ),
            Self::CertificateRevoked { reason } => {
                write!(f, "peer certificate revoked: {reason}")
            }
            Self::InvalidMagic => write!(f, "invalid cluster frame magic"),
            Self::UnsupportedVersion { found, expected } => write!(
                f,
                "unsupported cluster protocol version {found}, expected {expected}"
            ),
            Self::ProtocolViolation(msg) => write!(f, "cluster protocol violation: {msg}"),
            Self::UnsupportedProtocol {
                kind,
                status,
                detail,
            } => write!(
                f,
                "unsupported protocol `{kind}` (status {status}): {detail}"
            ),
            Self::FrameTooLarge { size, max } => {
                write!(f, "cluster frame size {size} exceeds limit {max}")
            }
            Self::TooManyHeaders { count, max } => {
                write!(f, "cluster header count {count} exceeds limit {max}")
            }
            Self::HeadersTooLarge { size, max } => {
                write!(f, "cluster total header bytes {size} exceeds limit {max}")
            }
            Self::BodyTooLarge { size, max } => {
                write!(f, "cluster body size {size} exceeds limit {max}")
            }
            Self::UpstreamResponseTooLarge { kind, size, max } => {
                write!(
                    f,
                    "cluster upstream response {kind} size {size} exceeds limit {max}"
                )
            }
            Self::Timeout { operation, timeout } => write!(
                f,
                "cluster `{operation}` timed out after {}ms",
                timeout.as_millis()
            ),
            Self::Cancelled { request_id, reason } => {
                write!(f, "cluster request {request_id} cancelled ({reason:?})")
            }
            Self::Overloaded { retry_after } => match retry_after {
                Some(wait) => write!(
                    f,
                    "cluster gateway overloaded, retry after {}s",
                    ceil_seconds(*wait)
                ),
                None => write!(f, "cluster gateway overloaded"),
            },
            Self::NodeUnavailable {
                retry_after,
                reason,
            } => match retry_after {
                Some(wait) => write!(
                    f,
                    "cluster node unavailable ({reason}), retry after {}s",
                    ceil_seconds(*wait)
                ),
                None => write!(f, "cluster node unavailable: {reason}"),
            },
            Self::RouteNotFound { path } => write!(f, "cluster route not found for `{path}`"),
            Self::StreamOpenFailed(msg) => write!(f, "failed to open yamux stream: {msg}"),
            Self::ConnectionClosed => write!(f, "cluster connection closed"),
            Self::UnexpectedEof => write!(f, "unexpected eof while reading cluster frame"),
            Self::Io(err) => write!(f, "cluster io error: {err}"),
        }
    }
}

impl std::error::Error for ClusterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

fn ceil_seconds(duration: Duration) -> u64 {
    let secs = duration.as_secs();
    let rounded = if duration.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else {
        secs
    };
    rounded.max(1)
}

fn duration_to_retry_after(duration: Duration) -> HeaderValue {
    let secs = ceil_seconds(duration);
    HeaderValue::from_str(&secs.to_string()).unwrap_or_else(|_| HeaderValue::from_static("1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_errors_and_handles_post_commit_actions() {
        let overloaded = ClusterError::Overloaded {
            retry_after: Some(Duration::from_millis(1200)),
        }
        .into_kastron_error();
        assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(overloaded.code(), "cluster_overloaded");

        let leak = ClusterError::IdentityMismatch {
            declared: "worker-secret-01".to_string(),
            authenticated: "worker-real-02".to_string(),
        }
        .into_kastron_error();
        assert_eq!(leak.status(), StatusCode::BAD_GATEWAY);
        assert!(!leak.message().contains("worker-secret-01"));
        assert!(!leak.message().contains("worker-real-02"));

        let unsupported_501 = ClusterError::UnsupportedProtocol {
            kind: "upgrade",
            status: 501,
            detail: "secret-header".to_string(),
        }
        .into_kastron_error();
        assert_eq!(unsupported_501.status(), StatusCode::NOT_IMPLEMENTED);
        assert!(!unsupported_501.message().contains("secret-header"));

        let unsupported_426 = ClusterError::UnsupportedProtocol {
            kind: "upgrade",
            status: 426,
            detail: "upgrade".to_string(),
        }
        .into_kastron_error();
        assert_eq!(unsupported_426.status(), StatusCode::UPGRADE_REQUIRED);

        let pre = ClusterError::Timeout {
            operation: "tunnel_request",
            timeout: Duration::from_secs(2),
        }
        .into_failure_action(ResponsePhase::BeforeHeadersCommitted);
        assert!(
            matches!(pre, ClusterFailureAction::Respond(err) if err.status() == StatusCode::GATEWAY_TIMEOUT)
        );

        let post_timeout = ClusterError::Timeout {
            operation: "tunnel_request",
            timeout: Duration::from_secs(2),
        }
        .into_failure_action(ResponsePhase::AfterHeadersCommitted);
        assert!(matches!(
            post_timeout,
            ClusterFailureAction::PostCommit(PostCommitAction::AbortStream)
        ));

        let post_revoked = ClusterError::CertificateRevoked {
            reason: "revoked".to_string(),
        }
        .into_failure_action(ResponsePhase::AfterHeadersCommitted);
        assert!(matches!(
            post_revoked,
            ClusterFailureAction::PostCommit(PostCommitAction::CloseConnection)
        ));

        assert_eq!(duration_to_retry_after(Duration::ZERO), "1");
        assert_eq!(duration_to_retry_after(Duration::from_millis(1001)), "2");

        let upstream_big = ClusterError::UpstreamResponseTooLarge {
            kind: "body",
            size: 2048,
            max: 1024,
        };
        let mapped = upstream_big.into_kastron_error();
        assert_eq!(mapped.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(mapped.code(), "cluster_upstream_response_too_large");
        assert!(matches!(
            upstream_big.into_failure_action(ResponsePhase::AfterHeadersCommitted),
            ClusterFailureAction::PostCommit(PostCommitAction::AbortStream)
        ));
    }
}
