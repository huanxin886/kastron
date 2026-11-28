//! Kastron HTTP 网关桥接与热发布模块集成。
//!
//! 职责边界：
//! - 鉴权 100% 留在 Kastron 方法内侧 `AuthGate` 完成；已鉴权路由默认采用安全白名单转发请求头，
//!   同时叠加黑名单、自定义剥离头与 Edge 透传的 `ConnectionNominatedProtectedHeaders`，
//!   杜绝标准或自定义鉴权凭据头漏入 WIT；
//! - 单一单调时钟 `Instant` 截止时间贯穿读体、排队、执行与响应返回全链路；
//! - 请求体通过 `RawRequest::into_limited_bytes_with_trailers` 收紧上限，遇实际 chunked trailers 拒返 `501`；
//! - 每次调用挂接 `CancellationToken` + `CancelOnDropFuture`，客户端断连或超时 Drop 时立即取消并归还许可；
//! - 响应出口强制校验 `200..=599`，处理 `HEAD`（已知非空体保留精确 `Content-Length` + 空体，空体返回
//!   `UnknownLengthEmptyBody` 省略 `Content-Length`）、`204`/`304`（无体无 `Content-Length`）及
//!   `205`（空体且 `Content-Length: 0`）。

#[cfg(feature = "reload")]
mod module;
mod types;

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::header::{self, HeaderValue};
use http::{HeaderMap, Response, StatusCode};
use kastron::http::edge::ConnectionNominatedProtectedHeaders;
use kastron::{KastronError, KastronResult, RawRequest, VerifiedCaller};
use tokio::time::Instant;

use crate::error::{WasmError, WasmResult};
use crate::host::cancellation::CancellationToken;
use crate::host::headers::is_forbidden_request_header;
use crate::runtime::{RegistrationId, WasmInvokeInput, WasmInvokeOutput, WasmRuntime};

#[cfg(feature = "reload")]
pub use module::{WASM_RUNTIME_SERVICE, WasmPluginModule, WasmPluginRegistration};
pub use types::{
    DEFAULT_SAFE_FORWARD_HEADERS, RequestHeaderForwardPolicy, UnknownLengthEmptyBody,
    WasmGatewayBody, WasmProxyFuture, WasmProxyResponse, WasmRouteConfig,
};

/// RAII 取消守卫：未显式解除前一旦被 Drop，立即向关联的 [`CancellationToken`] 发出取消信号。
struct CancelOnDropGuard {
    token: CancellationToken,
    disarmed: bool,
}

impl CancelOnDropGuard {
    fn new(token: CancellationToken) -> Self {
        Self {
            token,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for CancelOnDropGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.token.cancel();
        }
    }
}

/// 包装异步调用 Future，确保 Future 被中途 Drop 时先触发 `CancelOnDropGuard::drop`
/// 唤醒取消信号，再析构内层调用 Future 释放 `Store`、宿主 I/O 与信号量许可。
struct CancelOnDropFuture<T> {
    guard: CancelOnDropGuard,
    fut: Pin<Box<dyn Future<Output = T> + Send>>,
}

impl<T> CancelOnDropFuture<T> {
    fn new<F>(token: CancellationToken, fut: F) -> Self
    where
        F: Future<Output = T> + Send + 'static,
    {
        Self {
            guard: CancelOnDropGuard::new(token),
            fut: Box::pin(fut),
        }
    }
}

impl<T> Future for CancelOnDropFuture<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match this.fut.as_mut().poll(cx) {
            Poll::Ready(out) => {
                this.guard.disarm();
                Poll::Ready(out)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// 校验入站头预算并按转发策略、`Connection` 动态逐跳头及 Edge 受保护头点名元数据执行完整清洗。
fn extract_sanitized_request_headers(
    headers: &HeaderMap,
    nominated_protected: Option<&ConnectionNominatedProtectedHeaders>,
    policy: &RequestHeaderForwardPolicy,
    has_verified_caller: bool,
    max_headers: usize,
    max_header_bytes: usize,
) -> WasmResult<Vec<(String, String)>> {
    if headers.len() > max_headers {
        return Err(WasmError::RequestLimitExceeded {
            kind: "headers",
            size: headers.len(),
            max: max_headers,
        });
    }

    let mut total_bytes = 0usize;
    for (name, value) in headers {
        total_bytes = total_bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len());
        if total_bytes > max_header_bytes {
            return Err(WasmError::RequestLimitExceeded {
                kind: "header_bytes",
                size: total_bytes,
                max: max_header_bytes,
            });
        }
    }

    let mut dynamic_hop: HashSet<String> = HashSet::new();
    for value in headers.get_all(header::CONNECTION) {
        let lossy = String::from_utf8_lossy(value.as_bytes());
        for token in lossy.split(',') {
            let lowered = token.trim().to_ascii_lowercase();
            if !lowered.is_empty() {
                dynamic_hop.insert(lowered);
            }
        }
    }

    let (allow_set, stripped_set): (Option<HashSet<String>>, HashSet<String>) = match policy {
        RequestHeaderForwardPolicy::SafeAuto {
            extra_allowed_headers,
            extra_stripped_headers,
        } => {
            let allow = if has_verified_caller {
                let mut set: HashSet<String> = DEFAULT_SAFE_FORWARD_HEADERS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                for h in extra_allowed_headers {
                    set.insert(h.trim().to_ascii_lowercase());
                }
                Some(set)
            } else {
                None
            };
            let stripped = extra_stripped_headers
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            (allow, stripped)
        }
        RequestHeaderForwardPolicy::AllowList {
            allowed_headers,
            extra_stripped_headers,
        } => {
            let allow = allowed_headers
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            let stripped = extra_stripped_headers
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            (Some(allow), stripped)
        }
        RequestHeaderForwardPolicy::DenyList {
            extra_stripped_headers,
        } => {
            let stripped = extra_stripped_headers
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            (None, stripped)
        }
    };

    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_forbidden_request_header(&lower)
            || dynamic_hop.contains(&lower)
            || stripped_set.contains(&lower)
            || nominated_protected.is_some_and(|n| n.contains(&lower))
        {
            continue;
        }
        if let Some(ref allowed) = allow_set {
            if !allowed.contains(&lower) {
                continue;
            }
        }
        let Ok(val_str) = value.to_str() else {
            continue;
        };
        out.push((lower, val_str.to_string()));
    }
    Ok(out)
}

/// 按 RFC 9110 语义安全组装对外 HTTP 响应：
/// - 强制最终状态码位于 `200..=599`（排除 `1xx` 与 `600..=999`）；
/// - 剥离插件伪造的 `Content-Length`/`Transfer-Encoding`/`Trailer`；
/// - `204`/`304`：强制空体且不含 `Content-Length`；
/// - `205 Reset Content`：强制空体且 `Content-Length: 0`（RFC 9110 §15.3.6）；
/// - `HEAD`：若 Guest 返回非空体则以 `body.len()` 写入唯一 `Content-Length` + 空体；
///   若 Guest 返回空体则返回 `UnknownLengthEmptyBody` 令 Kastron 出口省略 `Content-Length`（RFC 9110 §8.6）；
/// - 其余响应按实际 `body.len()` 写入唯一 `Content-Length`。
fn assemble_http_response(
    request_method: &str,
    output: WasmInvokeOutput,
) -> KastronResult<WasmProxyResponse> {
    let status = output.status;
    let code = status.as_u16();
    if !(200..=599).contains(&code) {
        return Err(WasmError::ResponseLimitExceeded {
            kind: "status_code",
            size: usize::from(code),
            max: 599,
        }
        .into_kastron_error());
    }

    let mut headers = output.headers;
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::TRAILER);

    let body = if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        WasmGatewayBody::empty_known()
    } else if status == StatusCode::RESET_CONTENT {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        WasmGatewayBody::empty_known()
    } else if request_method.eq_ignore_ascii_case("HEAD") {
        if !output.body.is_empty() {
            if let Ok(len_val) = HeaderValue::from_str(&output.body.len().to_string()) {
                headers.insert(header::CONTENT_LENGTH, len_val);
            }
            WasmGatewayBody::empty_known()
        } else {
            WasmGatewayBody::unknown_length_empty()
        }
    } else {
        if let Ok(len_val) = HeaderValue::from_str(&output.body.len().to_string()) {
            headers.insert(header::CONTENT_LENGTH, len_val);
        }
        WasmGatewayBody::full(output.body)
    };

    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    Ok(resp)
}

async fn forward_raw_request_inner(
    runtime: &WasmRuntime,
    route_cfg: &WasmRouteConfig,
    registration_id: Option<RegistrationId>,
    caller: Option<VerifiedCaller>,
    raw: RawRequest,
) -> KastronResult<WasmProxyResponse> {
    route_cfg
        .validate()
        .map_err(|err| err.into_kastron_error())?;

    let limits = &runtime.config().limits;
    let effective_timeout = route_cfg
        .timeout
        .map_or(limits.default_invocation_timeout, |t| {
            t.min(limits.default_invocation_timeout)
        });
    // 单一单调时钟截止时间贯穿读体、排队、WASM 执行、宿主 I/O 与返回前复检。
    let deadline = Instant::now() + effective_timeout;

    let effective_max_body = route_cfg
        .max_body_bytes
        .unwrap_or(usize::MAX)
        .min(limits.max_request_body_bytes)
        .min(raw.effective_hard_limit());
    let _ = raw.check_content_length(effective_max_body)?;

    let method = raw.method().as_str().to_string();
    let path = route_cfg
        .path_override
        .clone()
        .unwrap_or_else(|| raw.uri().path().to_string());
    let query = raw.uri().query().map(str::to_string);

    let verified_caller = caller.as_ref().or_else(|| raw.caller());
    let has_verified_caller = verified_caller.is_some();
    let caller_subject = verified_caller.map(|c| c.subject().to_string());
    let caller_scheme = verified_caller.map(|c| c.scheme().to_string());
    let nominated_protected = raw
        .extensions()
        .get::<ConnectionNominatedProtectedHeaders>()
        .copied();

    let sanitized_headers = extract_sanitized_request_headers(
        raw.headers(),
        nominated_protected.as_ref(),
        &route_cfg.request_headers,
        has_verified_caller,
        limits.max_headers,
        limits.max_header_bytes,
    )
    .map_err(|err| err.into_kastron_error())?;

    let (body, saw_trailers) = match tokio::time::timeout_at(
        deadline,
        raw.into_limited_bytes_with_trailers(effective_max_body),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(WasmError::ExecutionTimeout {
                timeout: effective_timeout,
            }
            .into_kastron_error());
        }
    };

    if Instant::now() >= deadline {
        return Err(WasmError::ExecutionTimeout {
            timeout: effective_timeout,
        }
        .into_kastron_error());
    }

    if saw_trailers {
        return Err(KastronError::new(
            StatusCode::NOT_IMPLEMENTED,
            "wasm_trailers_not_supported",
            "http chunked trailers are not supported by wasm gateway",
        ));
    }

    let cancel_token = CancellationToken::new();
    let cancel_signal = cancel_token.signal();

    let mut input = WasmInvokeInput::new(method.clone(), path)
        .with_headers(sanitized_headers)
        .with_body(body)
        .with_timeout(effective_timeout)
        .with_cancellation(cancel_signal);
    if let Some(q) = query {
        input = input.with_query(q);
    }
    if let (Some(subject), Some(scheme)) = (caller_subject, caller_scheme) {
        input = input.with_caller(subject, scheme);
    }
    if let Some(allow_cookie) = route_cfg.allow_response_set_cookie {
        input = input.with_allow_response_set_cookie(allow_cookie);
    }

    let runtime_owned = runtime.clone();
    let plugin_id = route_cfg.plugin_id.clone();
    let output = CancelOnDropFuture::new(cancel_token, async move {
        match registration_id {
            Some(reg_id) => {
                runtime_owned
                    .invoke_by_registration_with_deadline(reg_id, input, deadline)
                    .await
            }
            None => {
                runtime_owned
                    .invoke_with_deadline(&plugin_id, input, deadline)
                    .await
            }
        }
    })
    .await
    .map_err(|err| err.into_kastron_error())?;

    if Instant::now() >= deadline {
        return Err(WasmError::ExecutionTimeout {
            timeout: effective_timeout,
        }
        .into_kastron_error());
    }

    assemble_http_response(&method, output)
}

/// 按逻辑插件名将单次 Kastron [`RawRequest`] 安全转发至 [`WasmRuntime`]。
pub async fn forward_raw_request(
    runtime: &WasmRuntime,
    route_cfg: &WasmRouteConfig,
    caller: Option<VerifiedCaller>,
    raw: RawRequest,
) -> KastronResult<WasmProxyResponse> {
    forward_raw_request_inner(runtime, route_cfg, None, caller, raw).await
}

/// 按不可变代际 [`RegistrationId`] 将单次 Kastron [`RawRequest`] 安全转发至 [`WasmRuntime`]。
pub async fn forward_raw_request_by_registration(
    runtime: &WasmRuntime,
    registration_id: RegistrationId,
    route_cfg: &WasmRouteConfig,
    caller: Option<VerifiedCaller>,
    raw: RawRequest,
) -> KastronResult<WasmProxyResponse> {
    forward_raw_request_inner(runtime, route_cfg, Some(registration_id), caller, raw).await
}

/// 构造可直接注册到 `KastronAppBuilder::route` 的 WASM 网关代理 Handler（按逻辑插件名解析）。
pub fn wasm_proxy_handler(
    runtime: Arc<WasmRuntime>,
    route_cfg: WasmRouteConfig,
) -> impl Fn(Option<VerifiedCaller>, RawRequest) -> WasmProxyFuture + Clone + Send + Sync + 'static
{
    move |caller: Option<VerifiedCaller>, raw: RawRequest| {
        let runtime = Arc::clone(&runtime);
        let route_cfg = route_cfg.clone();
        Box::pin(async move { forward_raw_request(&runtime, &route_cfg, caller, raw).await })
    }
}

/// 构造绑定不可变代际 [`RegistrationId`] 的 WASM 网关代理 Handler。
pub fn wasm_proxy_handler_by_registration(
    runtime: Arc<WasmRuntime>,
    registration_id: RegistrationId,
    route_cfg: WasmRouteConfig,
) -> impl Fn(Option<VerifiedCaller>, RawRequest) -> WasmProxyFuture + Clone + Send + Sync + 'static
{
    move |caller: Option<VerifiedCaller>, raw: RawRequest| {
        let runtime = Arc::clone(&runtime);
        let route_cfg = route_cfg.clone();
        Box::pin(async move {
            forward_raw_request_by_registration(&runtime, registration_id, &route_cfg, caller, raw)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WasmRuntimeConfig;
    use bytes::Bytes;
    use http::header::HeaderName;
    use http_body::Body;
    use kastron::{AccessPolicy, KastronApp, RouteSpec};
    use std::time::Duration;

    #[test]
    fn route_config_builder_and_header_policy_validation() {
        let valid = WasmRouteConfig::new("demo-plugin_1.0")
            .with_max_body_bytes(4096)
            .with_timeout(Duration::from_secs(2))
            .with_allow_response_set_cookie(true)
            .with_path_override("/v1/echo")
            .with_allowed_request_header("x-trace-id")
            .with_stripped_request_header("x-custom-secret");
        assert!(valid.validate().is_ok());

        assert!(
            WasmRouteConfig::new("ok")
                .with_allowed_request_header("authorization")
                .validate()
                .is_err()
        );
        assert!(WasmRouteConfig::new("").validate().is_err());
        assert!(
            WasmRouteConfig::new("ok")
                .with_timeout(Duration::ZERO)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn protected_route_strips_custom_auth_headers_and_nominated_protected_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-custom-corp-key"),
            HeaderValue::from_static("corp-secret"),
        );
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            HeaderName::from_static("x-trace-id"),
            HeaderValue::from_static("trace-ok"),
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret"),
        );

        let policy =
            RequestHeaderForwardPolicy::safe_auto().with_extra_allowed_header("x-trace-id");
        let sanitized =
            extract_sanitized_request_headers(&headers, None, &policy, true, 64, 16 * 1024)
                .expect("sanitized");
        assert!(
            !sanitized.iter().any(|(k, _)| k == "x-custom-corp-key"),
            "custom auth header must be stripped on authenticated route"
        );
        assert!(sanitized.iter().any(|(k, _)| k == "content-type"));
        assert!(sanitized.iter().any(|(k, _)| k == "x-trace-id"));
    }

    #[test]
    fn assemble_response_handles_head_204_205_304_and_invalid_600() {
        let make_output = |status: StatusCode, body: &'static [u8]| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("99999"));
            WasmInvokeOutput {
                status,
                headers,
                body: Bytes::from_static(body),
                logs: Vec::new(),
                elapsed: Duration::from_millis(1),
            }
        };

        let head_known = assemble_http_response("HEAD", make_output(StatusCode::OK, b"hello"))
            .expect("head known");
        assert_eq!(
            head_known.headers().get(header::CONTENT_LENGTH).unwrap(),
            "5"
        );
        assert!(head_known.body().is_end_stream());

        let head_unknown =
            assemble_http_response("HEAD", make_output(StatusCode::OK, b"")).expect("head unknown");
        assert!(head_unknown.headers().get(header::CONTENT_LENGTH).is_none());
        assert_eq!(head_unknown.body().size_hint().exact(), None);

        let reset = assemble_http_response("POST", make_output(StatusCode::RESET_CONTENT, b"drop"))
            .expect("205");
        assert_eq!(reset.headers().get(header::CONTENT_LENGTH).unwrap(), "0");
        assert_eq!(reset.body().size_hint().exact(), Some(0));

        let status_600 = StatusCode::from_u16(600).expect("http crate parses 600");
        let err = assemble_http_response("GET", make_output(status_600, b""))
            .expect_err("600 must be rejected");
        assert_eq!(err.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn mounts_wasm_proxy_handler_onto_kastron_app_builder() {
        let runtime = Arc::new(WasmRuntime::new(WasmRuntimeConfig::default()).expect("runtime"));
        let app = KastronApp::builder()
            .route(
                RouteSpec::post("wasm.echo", "/wasm/echo", AccessPolicy::public()),
                wasm_proxy_handler(
                    Arc::clone(&runtime),
                    WasmRouteConfig::new("echo-plugin").with_max_body_bytes(1024),
                ),
            )
            .build()
            .expect("build kastron app");
        assert_eq!(app.routes().len(), 1);
        runtime.shutdown();
    }
}
