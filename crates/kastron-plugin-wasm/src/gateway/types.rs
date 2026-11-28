use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http::header::HeaderName;
use http_body::{Body, Frame, SizeHint};
use kastron::KastronResult;

use crate::config::{HARD_MAX_INVOCATION_TIMEOUT, HARD_MAX_REQUEST_BODY_BYTES, validate_plugin_id};
use crate::error::{WasmError, WasmResult};
use crate::host::headers::is_forbidden_request_header;

/// 已鉴权路由在 `RequestHeaderForwardPolicy::SafeAuto` 模式下默认允许转发到 WIT 的安全请求头白名单。
pub const DEFAULT_SAFE_FORWARD_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-type",
    "x-request-id",
    "traceparent",
    "tracestate",
    "user-agent",
];

/// 空体但长度未知的 HTTP 响应体（`size_hint().exact() == None`）。
///
/// 当 `HEAD` 请求下 Guest 返回空体时，网关无法推断对应 `GET` 表示的真实字节长度；
/// 返回本类型使 Kastron 核心出口省略 `Content-Length`（RFC 9110 §8.6），避免伪造 `Content-Length: 0`。
#[derive(Clone, Copy, Debug, Default)]
pub struct UnknownLengthEmptyBody;

impl Body for UnknownLengthEmptyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::new()
    }
}

/// WASM 网关统一响应体（区分精确字节体与 `HEAD` 未知长度空体）。
#[derive(Clone, Debug)]
pub enum WasmGatewayBody {
    Full(Option<Bytes>),
    UnknownLengthEmpty(UnknownLengthEmptyBody),
}

impl WasmGatewayBody {
    pub fn full(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self::Full(None)
        } else {
            Self::Full(Some(bytes))
        }
    }

    pub const fn empty_known() -> Self {
        Self::Full(None)
    }

    pub const fn unknown_length_empty() -> Self {
        Self::UnknownLengthEmpty(UnknownLengthEmptyBody)
    }
}

impl Body for WasmGatewayBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(slot) => match slot.take() {
                Some(bytes) if !bytes.is_empty() => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                _ => Poll::Ready(None),
            },
            Self::UnknownLengthEmpty(inner) => Pin::new(inner).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(slot) => slot.as_ref().is_none_or(Bytes::is_empty),
            Self::UnknownLengthEmpty(inner) => inner.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(slot) => {
                let len = slot.as_ref().map_or(0, Bytes::len) as u64;
                SizeHint::with_exact(len)
            }
            Self::UnknownLengthEmpty(inner) => inner.size_hint(),
        }
    }
}

/// WASM 网关代理响应类型（实现 `axum::response::IntoResponse`）。
pub type WasmProxyResponse = Response<WasmGatewayBody>;

/// WASM 网关异步代理返回 Future 别名。
pub type WasmProxyFuture = Pin<Box<dyn Future<Output = KastronResult<WasmProxyResponse>> + Send>>;

/// 入站请求头向 WIT 边界转发的安全策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestHeaderForwardPolicy {
    /// 默认安全策略：请求携带 `VerifiedCaller` 时强制仅转发安全白名单 + `extra_allowed_headers`；
    /// 公开路由透传常规非敏感业务头。所有分支均二次叠加黑名单、`extra_stripped_headers` 与
    /// Edge `ConnectionNominatedProtectedHeaders` 剥离。
    SafeAuto {
        extra_allowed_headers: Vec<String>,
        extra_stripped_headers: Vec<String>,
    },
    /// 无论是否鉴权均严格按显式白名单转发，并叠加禁止名单与自定义剥离头。
    AllowList {
        allowed_headers: Vec<String>,
        extra_stripped_headers: Vec<String>,
    },
    /// 仅按黑名单与自定义剥离头过滤（仅建议用于确认无自定义凭据头的公开路由）。
    DenyList { extra_stripped_headers: Vec<String> },
}

impl Default for RequestHeaderForwardPolicy {
    fn default() -> Self {
        Self::safe_auto()
    }
}

impl RequestHeaderForwardPolicy {
    pub fn safe_auto() -> Self {
        Self::SafeAuto {
            extra_allowed_headers: Vec::new(),
            extra_stripped_headers: Vec::new(),
        }
    }

    pub fn allow_list<I, S>(allowed: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::AllowList {
            allowed_headers: allowed.into_iter().map(Into::into).collect(),
            extra_stripped_headers: Vec::new(),
        }
    }

    pub fn deny_list() -> Self {
        Self::DenyList {
            extra_stripped_headers: Vec::new(),
        }
    }

    pub fn with_extra_allowed_header(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        match &mut self {
            Self::SafeAuto {
                extra_allowed_headers,
                ..
            } => extra_allowed_headers.push(name),
            Self::AllowList {
                allowed_headers, ..
            } => allowed_headers.push(name),
            Self::DenyList { .. } => {}
        }
        self
    }

    pub fn with_extra_stripped_header(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        match &mut self {
            Self::SafeAuto {
                extra_stripped_headers,
                ..
            }
            | Self::AllowList {
                extra_stripped_headers,
                ..
            }
            | Self::DenyList {
                extra_stripped_headers,
            } => extra_stripped_headers.push(name),
        }
        self
    }

    pub fn validate(&self) -> WasmResult<()> {
        let validate_name = |raw: &str, allow_forbidden: bool| -> WasmResult<()> {
            let trimmed = raw.trim();
            if trimmed.is_empty() || HeaderName::from_bytes(trimmed.as_bytes()).is_err() {
                return Err(WasmError::InvalidConfig(format!(
                    "invalid header name `{raw}` in request header policy"
                )));
            }
            if !allow_forbidden && is_forbidden_request_header(trimmed) {
                return Err(WasmError::InvalidConfig(format!(
                    "forbidden header `{raw}` cannot be allow-listed for WASM guest"
                )));
            }
            Ok(())
        };

        match self {
            Self::SafeAuto {
                extra_allowed_headers,
                extra_stripped_headers,
            } => {
                for h in extra_allowed_headers {
                    validate_name(h, false)?;
                }
                for h in extra_stripped_headers {
                    validate_name(h, true)?;
                }
            }
            Self::AllowList {
                allowed_headers,
                extra_stripped_headers,
            } => {
                for h in allowed_headers {
                    validate_name(h, false)?;
                }
                for h in extra_stripped_headers {
                    validate_name(h, true)?;
                }
            }
            Self::DenyList {
                extra_stripped_headers,
            } => {
                for h in extra_stripped_headers {
                    validate_name(h, true)?;
                }
            }
        }
        Ok(())
    }
}

/// 挂载到 Kastron 路由的单条 WASM 插件代理配置。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmRouteConfig {
    /// 目标插件 ID（须已在 `WasmRuntime` 中编译注册）。
    pub plugin_id: String,
    /// 路由级请求体硬上限；实际执行上限收紧为 `min(route_limit, runtime_max_request_body, raw.effective_hard_limit())`。
    pub max_body_bytes: Option<usize>,
    /// 单条路由可选总超时覆盖；最终有效超时仍受 `WasmResourceLimits::default_invocation_timeout` 钳制。
    pub timeout: Option<Duration>,
    /// 可选覆盖是否允许该路由透传插件返回的 `Set-Cookie`（默认沿用 `WasmRuntimeConfig::allow_response_set_cookie`）。
    pub allow_response_set_cookie: Option<bool>,
    /// 可选覆盖发往插件的逻辑路径；为 `None` 时透传原始请求 `uri().path()`。
    pub path_override: Option<String>,
    /// 入站请求头向 WIT 边界转发的安全策略（默认 `SafeAuto`：受保护路由强制白名单防自定义凭据头泄露）。
    pub request_headers: RequestHeaderForwardPolicy,
}

impl WasmRouteConfig {
    pub fn new(plugin_id: impl Into<String>) -> Self {
        Self {
            plugin_id: plugin_id.into(),
            max_body_bytes: None,
            timeout: None,
            allow_response_set_cookie: None,
            path_override: None,
            request_headers: RequestHeaderForwardPolicy::default(),
        }
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = Some(max_body_bytes);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_allow_response_set_cookie(mut self, allow: bool) -> Self {
        self.allow_response_set_cookie = Some(allow);
        self
    }

    pub fn with_path_override(mut self, path: impl Into<String>) -> Self {
        self.path_override = Some(path.into());
        self
    }

    pub fn with_request_header_policy(mut self, policy: RequestHeaderForwardPolicy) -> Self {
        self.request_headers = policy;
        self
    }

    pub fn with_allowed_request_header(mut self, name: impl Into<String>) -> Self {
        self.request_headers = self.request_headers.with_extra_allowed_header(name);
        self
    }

    pub fn with_stripped_request_header(mut self, name: impl Into<String>) -> Self {
        self.request_headers = self.request_headers.with_extra_stripped_header(name);
        self
    }

    /// 校验路由配置的静态边界约束，防止非法路径、非法头策略或越界预算流入网关。
    pub fn validate(&self) -> WasmResult<()> {
        validate_plugin_id(&self.plugin_id)?;
        self.request_headers.validate()?;
        if let Some(max_body) = self.max_body_bytes {
            if max_body > HARD_MAX_REQUEST_BODY_BYTES {
                return Err(WasmError::InvalidConfig(format!(
                    "route max_body_bytes ({max_body}) exceeds hard limit {HARD_MAX_REQUEST_BODY_BYTES}"
                )));
            }
        }
        if let Some(timeout) = self.timeout {
            if timeout.is_zero() || timeout > HARD_MAX_INVOCATION_TIMEOUT {
                return Err(WasmError::InvalidConfig(format!(
                    "route timeout ({}ms) must be within 1ms..={}ms",
                    timeout.as_millis(),
                    HARD_MAX_INVOCATION_TIMEOUT.as_millis()
                )));
            }
        }
        if let Some(ref path) = self.path_override {
            if path.is_empty()
                || !path.starts_with('/')
                || path.contains('\r')
                || path.contains('\n')
            {
                return Err(WasmError::InvalidConfig(
                    "route path_override must start with '/' and contain no CR/LF".to_string(),
                ));
            }
        }
        Ok(())
    }
}
