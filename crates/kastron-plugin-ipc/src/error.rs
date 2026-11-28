use std::fmt;
use std::time::Duration;

use http::{HeaderValue, StatusCode};
use kastron::KastronError;

use crate::protocol::CancelReason;

pub type IpcResult<T> = Result<T, IpcError>;

/// 插件 IPC 层统一结构化错误。
///
/// 内部保留足够排障细节用于宿主侧审计与日志，对外转为 [`KastronError`] 时强制脱敏，
/// 绝不暴露宿主文件路径、管道名、SID、会话令牌或原始操作系统错误细节。
#[derive(Debug)]
pub enum IpcError {
    InvalidConfig(String),
    BinaryPolicyViolation(String),
    SpawnFailed {
        reason: String,
    },
    PlatformError {
        operation: &'static str,
        code: u32,
    },
    UnauthorizedPeer {
        reason: String,
    },
    HandshakeFailed(String),
    TokenExpired,
    TokenInvalid,
    TokenReplayed,
    TokenAudienceMismatch,
    TokenScopeDenied,
    InvalidMagic,
    UnsupportedVersion {
        found: u16,
        expected: u16,
    },
    ProtocolViolation(String),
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
    Timeout {
        operation: &'static str,
        timeout: Duration,
    },
    Cancelled {
        request_id: u64,
        reason: CancelReason,
    },
    CircuitOpen {
        retry_after: Duration,
    },
    Overloaded {
        retry_after: Option<Duration>,
    },
    SidecarUnavailable(String),
    ConnectionClosed,
    UnexpectedEof,
    Io(std::io::Error),
}

impl IpcError {
    /// 将 IPC 内部错误映射为对外脱敏的 [`KastronError`]。
    ///
    /// - 熔断/过载 -> `503 Service Unavailable`（必带向上取整的 `Retry-After` 秒数）
    /// - 超时/取消 -> `504 Gateway Timeout`
    /// - 负载或头超限 -> `413 Payload Too Large`
    /// - 对端/侧车/协议/鉴权故障 -> `502 Bad Gateway`
    /// - 宿主静态配置/二进制策略违规 -> `500 Internal Server Error`
    pub fn into_kastron_error(&self) -> KastronError {
        match self {
            Self::InvalidConfig(_) | Self::BinaryPolicyViolation(_) => {
                KastronError::internal("plugin gateway misconfigured")
            }
            Self::FrameTooLarge { .. }
            | Self::TooManyHeaders { .. }
            | Self::HeadersTooLarge { .. }
            | Self::BodyTooLarge { .. } => {
                KastronError::payload_too_large("plugin ipc payload limit exceeded")
            }
            Self::Timeout { .. } | Self::Cancelled { .. } => {
                KastronError::gateway_timeout("plugin request timed out")
            }
            Self::CircuitOpen { retry_after } => {
                KastronError::service_unavailable("plugin temporarily unavailable")
                    .with_code("plugin_circuit_open")
                    .with_retry_after(duration_to_retry_after(*retry_after))
            }
            Self::Overloaded { retry_after } => {
                let wait = retry_after.unwrap_or_else(|| Duration::from_secs(1));
                KastronError::service_unavailable("plugin gateway overloaded")
                    .with_code("plugin_overloaded")
                    .with_retry_after(duration_to_retry_after(wait))
            }
            Self::SpawnFailed { .. }
            | Self::PlatformError { .. }
            | Self::UnauthorizedPeer { .. }
            | Self::HandshakeFailed(_)
            | Self::TokenExpired
            | Self::TokenInvalid
            | Self::TokenReplayed
            | Self::TokenAudienceMismatch
            | Self::TokenScopeDenied
            | Self::InvalidMagic
            | Self::UnsupportedVersion { .. }
            | Self::ProtocolViolation(_)
            | Self::SidecarUnavailable(_)
            | Self::ConnectionClosed
            | Self::UnexpectedEof
            | Self::Io(_) => KastronError::new(
                StatusCode::BAD_GATEWAY,
                "plugin_bad_gateway",
                "plugin backend failed",
            ),
        }
    }
}

impl From<IpcError> for KastronError {
    fn from(value: IpcError) -> Self {
        value.into_kastron_error()
    }
}

impl From<std::io::Error> for IpcError {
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

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid plugin ipc config: {msg}"),
            Self::BinaryPolicyViolation(msg) => write!(f, "plugin binary policy violation: {msg}"),
            Self::SpawnFailed { reason } => write!(f, "failed to spawn plugin sidecar: {reason}"),
            Self::PlatformError { operation, code } => {
                write!(
                    f,
                    "platform operation `{operation}` failed (os error {code})"
                )
            }
            Self::UnauthorizedPeer { reason } => write!(f, "unauthorized ipc peer: {reason}"),
            Self::HandshakeFailed(msg) => write!(f, "ipc handshake failed: {msg}"),
            Self::TokenExpired => write!(f, "ipc session token expired"),
            Self::TokenInvalid => write!(f, "ipc session token invalid"),
            Self::TokenReplayed => write!(f, "ipc session token already consumed"),
            Self::TokenAudienceMismatch => write!(f, "ipc session token audience mismatch"),
            Self::TokenScopeDenied => write!(f, "ipc session token scope denied"),
            Self::InvalidMagic => write!(f, "invalid ipc frame magic"),
            Self::UnsupportedVersion { found, expected } => {
                write!(
                    f,
                    "unsupported ipc protocol version {found}, expected {expected}"
                )
            }
            Self::ProtocolViolation(msg) => write!(f, "ipc protocol violation: {msg}"),
            Self::FrameTooLarge { size, max } => {
                write!(f, "ipc frame size {size} exceeds limit {max}")
            }
            Self::TooManyHeaders { count, max } => {
                write!(f, "ipc header count {count} exceeds limit {max}")
            }
            Self::HeadersTooLarge { size, max } => {
                write!(f, "ipc total header bytes {size} exceeds limit {max}")
            }
            Self::BodyTooLarge { size, max } => {
                write!(f, "ipc body size {size} exceeds limit {max}")
            }
            Self::Timeout { operation, timeout } => {
                write!(
                    f,
                    "ipc `{operation}` timed out after {}ms",
                    timeout.as_millis()
                )
            }
            Self::Cancelled { request_id, reason } => {
                write!(f, "ipc request {request_id} cancelled ({reason:?})")
            }
            Self::CircuitOpen { retry_after } => {
                write!(
                    f,
                    "plugin circuit breaker open, retry after {}s",
                    ceil_seconds(*retry_after)
                )
            }
            Self::Overloaded { retry_after } => match retry_after {
                Some(wait) => {
                    write!(
                        f,
                        "plugin gateway overloaded, retry after {}s",
                        ceil_seconds(*wait)
                    )
                }
                None => write!(f, "plugin gateway overloaded"),
            },
            Self::SidecarUnavailable(msg) => write!(f, "plugin sidecar unavailable: {msg}"),
            Self::ConnectionClosed => write!(f, "ipc connection closed"),
            Self::UnexpectedEof => write!(f, "unexpected eof while reading ipc frame"),
            Self::Io(err) => write!(f, "ipc io error: {err}"),
        }
    }
}

impl std::error::Error for IpcError {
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
    fn maps_errors_to_sanitized_kastron_errors() {
        let circuit = IpcError::CircuitOpen {
            retry_after: Duration::from_millis(1200),
        }
        .into_kastron_error();
        assert_eq!(circuit.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(circuit.code(), "plugin_circuit_open");
        assert!(!circuit.message().contains("pipe"));

        let timeout = IpcError::Timeout {
            operation: "invoke",
            timeout: Duration::from_secs(3),
        }
        .into_kastron_error();
        assert_eq!(timeout.status(), StatusCode::GATEWAY_TIMEOUT);

        let too_large = IpcError::BodyTooLarge {
            size: 2048,
            max: 1024,
        }
        .into_kastron_error();
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let leak_attempt = IpcError::SpawnFailed {
            reason: r"C:\secret\path\plugin.exe token=supersecret".to_string(),
        }
        .into_kastron_error();
        assert_eq!(leak_attempt.status(), StatusCode::BAD_GATEWAY);
        assert!(!leak_attempt.message().contains("secret"));
        assert!(!leak_attempt.message().contains("C:\\"));

        assert_eq!(duration_to_retry_after(Duration::from_millis(1)), "1");
        assert_eq!(duration_to_retry_after(Duration::from_millis(1001)), "2");
        assert_eq!(duration_to_retry_after(Duration::ZERO), "1");
    }
}
