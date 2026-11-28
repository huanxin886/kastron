use std::fmt;

use http::HeaderValue;
use kastron::{ErrorRenderContext, ErrorRenderer, KastronError, RenderedError, RequestId};
use serde::Serialize;

pub type PilotResult<T> = Result<T, PilotError>;

/// 脱敏后的存储内部错误分类，绝不携带 SQL 语句、文件路径或密钥内容。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageErrorKind {
    InitFailed,
    SchemaFailed,
    ReadFailed,
    WriteFailed,
    CheckpointFailed,
    PoolExhausted,
    EntropyUnavailable,
    Closed,
}

impl StorageErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InitFailed => "init_failed",
            Self::SchemaFailed => "schema_failed",
            Self::ReadFailed => "read_failed",
            Self::WriteFailed => "write_failed",
            Self::CheckpointFailed => "checkpoint_failed",
            Self::PoolExhausted => "pool_exhausted",
            Self::EntropyUnavailable => "entropy_unavailable",
            Self::Closed => "closed",
        }
    }
}

/// `kastron-pilot-hx` 统一领域与存储错误。
///
/// 所有向外转换为 [`KastronError`] 的路径均经过强制脱敏，禁止将 SQL 原文、文件路径、
/// 密钥摘要或底层 `rusqlite` 错误细节透出到 HTTP 响应体。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PilotError {
    InvalidConfig(String),
    BadRequest(String),
    Unauthorized {
        message: String,
        www_authenticate: Option<HeaderValue>,
    },
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    RateLimited {
        retry_after_secs: u64,
    },
    Overloaded {
        retry_after_secs: u64,
    },
    WriteWaitTimeout {
        retry_after_secs: u64,
    },
    StorageUnavailable {
        kind: StorageErrorKind,
        retry_after_secs: u64,
    },
    StorageInternal {
        kind: StorageErrorKind,
    },
}

impl PilotError {
    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::InvalidConfig(message.into())
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Unauthorized {
            message: message.into(),
            www_authenticate: None,
        }
    }

    pub fn unauthorized_with_challenge(message: impl Into<String>, challenge: HeaderValue) -> Self {
        Self::Unauthorized {
            message: message.into(),
            www_authenticate: Some(challenge),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden(message.into())
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self::RateLimited {
            retry_after_secs: retry_after_secs.max(1),
        }
    }

    pub fn overloaded(retry_after_secs: u64) -> Self {
        Self::Overloaded {
            retry_after_secs: retry_after_secs.max(1),
        }
    }

    pub fn write_wait_timeout(retry_after_secs: u64) -> Self {
        Self::WriteWaitTimeout {
            retry_after_secs: retry_after_secs.max(1),
        }
    }

    pub fn storage_unavailable(kind: StorageErrorKind, retry_after_secs: u64) -> Self {
        Self::StorageUnavailable {
            kind,
            retry_after_secs: retry_after_secs.max(1),
        }
    }

    pub fn storage_internal(kind: StorageErrorKind) -> Self {
        Self::StorageInternal { kind }
    }

    pub fn into_kastron_error(self) -> KastronError {
        match self {
            Self::InvalidConfig(_) => {
                // 配置详情可能含本地路径，对外部统一脱敏为 500。
                KastronError::internal("internal server error")
            }
            Self::BadRequest(msg) => KastronError::bad_request(msg),
            Self::Unauthorized {
                message,
                www_authenticate,
            } => {
                let err = KastronError::unauthorized(message);
                match www_authenticate {
                    Some(challenge) => err.with_www_authenticate(challenge),
                    None => err,
                }
            }
            Self::Forbidden(msg) => KastronError::forbidden(msg),
            Self::NotFound(msg) => KastronError::not_found(msg),
            Self::Conflict(msg) => KastronError::conflict(msg),
            Self::RateLimited { retry_after_secs } => {
                KastronError::too_many_requests("rate limit exceeded")
                    .with_code("rate_limited")
                    .with_retry_after(retry_after_header(retry_after_secs))
            }
            Self::Overloaded { retry_after_secs } => {
                KastronError::service_unavailable("storage write queue overloaded")
                    .with_code("storage_overloaded")
                    .with_retry_after(retry_after_header(retry_after_secs))
            }
            Self::WriteWaitTimeout { retry_after_secs } => {
                KastronError::service_unavailable("storage write wait budget exceeded")
                    .with_code("storage_write_timeout")
                    .with_retry_after(retry_after_header(retry_after_secs))
            }
            Self::StorageUnavailable {
                retry_after_secs, ..
            } => KastronError::service_unavailable("storage temporarily unavailable")
                .with_code("storage_unavailable")
                .with_retry_after(retry_after_header(retry_after_secs)),
            Self::StorageInternal { .. } => KastronError::internal("internal server error"),
        }
    }
}

impl From<PilotError> for KastronError {
    fn from(value: PilotError) -> Self {
        value.into_kastron_error()
    }
}

impl fmt::Display for PilotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid config: {msg}"),
            Self::BadRequest(msg) => write!(f, "bad request: {msg}"),
            Self::Unauthorized { message, .. } => write!(f, "unauthorized: {message}"),
            Self::Forbidden(msg) => write!(f, "forbidden: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::RateLimited { retry_after_secs } => {
                write!(f, "rate limited (retry after {retry_after_secs}s)")
            }
            Self::Overloaded { retry_after_secs } => {
                write!(f, "storage overloaded (retry after {retry_after_secs}s)")
            }
            Self::WriteWaitTimeout { retry_after_secs } => {
                write!(
                    f,
                    "storage write wait timeout (retry after {retry_after_secs}s)"
                )
            }
            Self::StorageUnavailable {
                kind,
                retry_after_secs,
            } => write!(
                f,
                "storage unavailable ({}, retry after {}s)",
                kind.as_str(),
                retry_after_secs
            ),
            Self::StorageInternal { kind } => {
                write!(f, "storage internal error ({})", kind.as_str())
            }
        }
    }
}

impl std::error::Error for PilotError {}

fn retry_after_header(secs: u64) -> HeaderValue {
    let clamped = secs.max(1);
    HeaderValue::from_str(&clamped.to_string()).unwrap_or_else(|_| HeaderValue::from_static("1"))
}

/// 兼容 `Hx-Api` 风格的统一脱敏 JSON 错误渲染器。
///
/// 输出固定结构：
/// `{"success": false, "error": {"code": "...", "message": "..."}, "request_id": "..."}`
/// 响应头中的 `Retry-After`、`Allow`、`WWW-Authenticate`、`x-request-id` 由 Kastron 的
/// `ErrorRendererLayer` 在统一出口严格保留。
#[derive(Clone, Copy, Debug, Default)]
pub struct HxErrorRenderer;

#[derive(Serialize)]
struct HxErrorEnvelope<'a> {
    success: bool,
    error: HxErrorBody<'a>,
    request_id: Option<&'a str>,
}

#[derive(Serialize)]
struct HxErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl HxErrorRenderer {
    /// 5xx 错误在渲染出口强制对 `code` 与 `message` 同时执行静态白名单映射，
    /// 防止任何动态构造的内部错误码、SQL 片段、路径或密钥文本泄露给外部客户端。
    fn sanitize_5xx(code: &str) -> (&'static str, &'static str) {
        match code {
            "storage_overloaded" => ("storage_overloaded", "storage write queue overloaded"),
            "storage_write_timeout" => (
                "storage_write_timeout",
                "storage write wait budget exceeded",
            ),
            "storage_unavailable" => ("storage_unavailable", "storage temporarily unavailable"),
            "auth_service_unavailable" => (
                "auth_service_unavailable",
                "authentication service temporarily unavailable",
            ),
            "service_unavailable" => ("service_unavailable", "service temporarily unavailable"),
            "gateway_timeout" => ("gateway_timeout", "upstream gateway timeout"),
            _ => ("internal_error", "internal server error"),
        }
    }
}

impl ErrorRenderer for HxErrorRenderer {
    fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
        let (code, message) = if ctx.status().is_server_error() {
            Self::sanitize_5xx(ctx.code())
        } else {
            (ctx.code(), ctx.message())
        };
        let envelope = HxErrorEnvelope {
            success: false,
            error: HxErrorBody { code, message },
            request_id: ctx.request_id().map(RequestId::as_str),
        };
        RenderedError::json(&envelope)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use http::{HeaderValue, Method, StatusCode, header};
    use kastron::{
        AccessPolicy, AuthError, AuthFuture, AuthVerifier, ClientPeerAddr, KastronAppBuilder,
        KastronError, KastronServer, RouteId, RouteSpec,
    };
    use tokio::net::TcpListener;

    use super::*;

    struct AlwaysUnavailableVerifier;

    impl AuthVerifier for AlwaysUnavailableVerifier {
        fn verify<'a>(
            &'a self,
            parts: &'a http::request::Parts,
            _route_id: &'a RouteId,
        ) -> AuthFuture<'a> {
            let has_peer = parts.extensions.get::<ClientPeerAddr>().is_some();
            Box::pin(async move {
                assert!(has_peer, "KastronServer must inject ClientPeerAddr");
                Err(AuthError::service_unavailable(
                    "backend write queue busy",
                    4,
                ))
            })
        }
    }

    #[test]
    fn pilot_error_maps_without_leaking_internals() {
        let cfg_err = PilotError::invalid_config("sqlite path C:\\secret\\prod.db invalid")
            .into_kastron_error();
        assert_eq!(cfg_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!cfg_err.message().contains("secret"));
        assert!(!cfg_err.message().contains("prod.db"));

        let timeout_err = PilotError::write_wait_timeout(2).into_kastron_error();
        assert_eq!(timeout_err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(timeout_err.code(), "storage_write_timeout");

        let overload_err = PilotError::overloaded(0).into_kastron_error();
        assert_eq!(overload_err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(overload_err.code(), "storage_overloaded");
    }

    async fn send_raw_http(addr: std::net::SocketAddr, request: String) -> String {
        tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).expect("connect");
            stream.write_all(request.as_bytes()).expect("write request");
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).expect("read response");
            String::from_utf8(buf).expect("utf8 response")
        })
        .await
        .expect("join tcp client")
    }

    #[tokio::test]
    async fn hx_error_renderer_preserves_headers_and_sanitizes_5xx() {
        let app = KastronAppBuilder::new()
            .with_error_renderer(HxErrorRenderer)
            .auth_verifier("unavailable_scheme", AlwaysUnavailableVerifier)
            .route(
                RouteSpec::get(
                    "auth_busy",
                    "/auth-busy",
                    AccessPolicy::protected("unavailable_scheme"),
                ),
                || async { Ok::<_, KastronError>(kastron::ApiOk::new("ok")) },
            )
            .route(
                RouteSpec::get("overloaded", "/overloaded", AccessPolicy::public()),
                || async {
                    Err::<kastron::ApiOk<&'static str>, KastronError>(
                        PilotError::write_wait_timeout(3).into_kastron_error(),
                    )
                },
            )
            .route(
                RouteSpec::get("secret_500", "/secret-500", AccessPolicy::public()),
                || async {
                    Err::<kastron::ApiOk<&'static str>, KastronError>(
                        KastronError::internal(
                            "SELECT * FROM api_keys WHERE path='C:\\hx\\prod.db' key=sk_live_123",
                        )
                        .with_code("sqlite_err_api_keys_C_prod_db"),
                    )
                },
            )
            .route(
                RouteSpec::get("unauth", "/unauth", AccessPolicy::public()),
                || async {
                    Err::<kastron::ApiOk<&'static str>, KastronError>(
                        PilotError::unauthorized_with_challenge(
                            "missing credentials",
                            HeaderValue::from_static("Bearer realm=\"hx-api\""),
                        )
                        .into_kastron_error(),
                    )
                },
            )
            .route(
                RouteSpec::new(
                    "only_post",
                    Method::POST,
                    "/only-post",
                    AccessPolicy::public(),
                ),
                || async { Ok::<_, KastronError>(kastron::ApiOk::new("ok")) },
            )
            .build()
            .expect("build kastron app");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let _ = KastronServer::new(listener, app)
                .run_with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        let res_503 = send_raw_http(
            addr,
            "GET /overloaded HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
        )
        .await;
        assert!(res_503.starts_with("HTTP/1.1 503"));
        assert!(res_503.to_ascii_lowercase().contains("retry-after: 3"));
        assert!(res_503.to_ascii_lowercase().contains("x-request-id: req_"));
        let body_503: serde_json::Value =
            serde_json::from_str(res_503.split("\r\n\r\n").nth(1).expect("body")).expect("json");
        assert_eq!(body_503["success"], false);
        assert_eq!(body_503["error"]["code"], "storage_write_timeout");
        assert!(body_503["request_id"].as_str().is_some());

        let res_500 = send_raw_http(
            addr,
            "GET /secret-500 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
        )
        .await;
        assert!(res_500.starts_with("HTTP/1.1 500"));
        assert!(!res_500.contains("SELECT"));
        assert!(!res_500.contains("prod.db"));
        assert!(!res_500.contains("sk_live_123"));
        let body_500: serde_json::Value =
            serde_json::from_str(res_500.split("\r\n\r\n").nth(1).expect("body")).expect("json");
        assert_eq!(body_500["success"], false);
        assert_eq!(body_500["error"]["code"], "internal_error");
        assert_eq!(body_500["error"]["message"], "internal server error");

        let res_401 = send_raw_http(
            addr,
            "GET /unauth HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
        )
        .await;
        assert!(res_401.starts_with("HTTP/1.1 401"));
        assert!(res_401.to_ascii_lowercase().contains(&format!(
            "{}: bearer realm=\"hx-api\"",
            header::WWW_AUTHENTICATE.as_str()
        )));

        let res_405 = send_raw_http(
            addr,
            "GET /only-post HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
        )
        .await;
        assert!(res_405.starts_with("HTTP/1.1 405"));
        assert!(res_405.to_ascii_lowercase().contains("allow:"));

        let res_auth_503 = send_raw_http(
            addr,
            "GET /auth-busy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
        )
        .await;
        assert!(res_auth_503.starts_with("HTTP/1.1 503"));
        assert!(res_auth_503.to_ascii_lowercase().contains("retry-after: 4"));
        let body_auth_503: serde_json::Value =
            serde_json::from_str(res_auth_503.split("\r\n\r\n").nth(1).expect("body"))
                .expect("json");
        assert_eq!(body_auth_503["success"], false);
        assert_eq!(body_auth_503["error"]["code"], "auth_service_unavailable");
        assert_eq!(
            body_auth_503["error"]["message"],
            "authentication service temporarily unavailable"
        );

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
    }
}
