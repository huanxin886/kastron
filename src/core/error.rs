use std::any::Any;
use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;
use std::future::Future;
use std::io::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Once};
use std::task::{Context, Poll, ready};

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use http_body::Body as HttpBody;
use pin_project_lite::pin_project;
use serde::Serialize;
use serde_json::Value;
use tower_layer::Layer;
use tower_service::Service;

use crate::core::types::{RawRequestTarget, RequestId};
use crate::http::edge::validation::is_valid_www_authenticate_value;

/// 在 Axum 路由层裁剪 `HEAD` 响应体之前捕获的原始响应体精确字节数（未知长度流为 `None`）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct OriginalHeadBodyExactLen(pub(crate) Option<u64>);

pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

pub type KastronResult<T> = Result<T, KastronError>;

thread_local! {
    static KASTRON_PANIC_SCOPE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

static SANITIZED_HOOK_ONCE: Once = Once::new();

struct PanicSanitizeScopeGuard;

impl PanicSanitizeScopeGuard {
    #[inline]
    fn enter() -> Self {
        KASTRON_PANIC_SCOPE_DEPTH.with(|depth| {
            depth.set(depth.get().saturating_add(1));
        });
        Self
    }
}

impl Drop for PanicSanitizeScopeGuard {
    #[inline]
    fn drop(&mut self) {
        KASTRON_PANIC_SCOPE_DEPTH.with(|depth| {
            depth.set(depth.get().saturating_sub(1));
        });
    }
}

/// 幂等安装支持线程局部作用域的脱敏 panic hook。
///
/// Rust 标准库在 `catch_unwind` 接管栈展开之前就会先调用全局 panic hook；
/// 仅在 Kastron 同步轮询/渲染/元数据查询/析构作用域内抑制原始 panic 负载打印，作用域外原样透传宿主既有 hook。
///
/// # 宿主全局 Hook 安装顺序契约
/// 1. 本函数内部通过 [`std::panic::take_hook`] 捕获并链式包裹调用时刻已注册的全局 hook；
/// 2. 若宿主应用需要注册自定义全局 panic hook（如崩溃上报组件），**必须在调用本函数、`KastronAppBuilder::build*()` 或 `KastronServer::new()` 之前先行安装宿主 hook**；
/// 3. 严禁在 Kastron 完成初始化之后再用不转发旧 hook 的 [`std::panic::set_hook`] 覆盖全局 hook，否则将绕过 Kastron 作用域脱敏保护。
pub fn install_sanitized_panic_hook() {
    SANITIZED_HOOK_ONCE.call_once(|| {
        let previous_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let in_kastron_scope = KASTRON_PANIC_SCOPE_DEPTH.with(|d| d.get() > 0);
            if in_kastron_scope {
                let _ = writeln!(
                    std::io::stderr(),
                    "kastron: panic intercepted and sanitized (payload redacted)"
                );
            } else {
                previous_hook(info);
            }
        }));
    });
}

/// 在脱敏作用域内释放自定义 panic 负载，防止恶意或故障 `Drop` 二次 panic 击穿运行期或泄露日志。
pub(crate) fn drop_panic_payload_safely(mut payload: Box<dyn Any + Send + 'static>) {
    install_sanitized_panic_hook();
    let _guard = PanicSanitizeScopeGuard::enter();
    for _ in 0..8 {
        match catch_unwind(AssertUnwindSafe(move || drop(payload))) {
            Ok(()) => return,
            Err(next_payload) => {
                payload = next_payload;
            }
        }
    }
    // 连续多层 Drop 反复 panic 属极端病态对象，放弃析构以阻止栈展开击穿进程。
    std::mem::forget(payload);
}

/// 在脱敏作用域内同步执行闭包并拦截任何栈展开。
#[inline]
pub(crate) fn run_in_sanitized_panic_scope<R>(f: impl FnOnce() -> R) -> Result<R, ()> {
    install_sanitized_panic_hook();
    let _guard = PanicSanitizeScopeGuard::enter();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Ok(value),
        Err(payload) => {
            drop_panic_payload_safely(payload);
            Err(())
        }
    }
}

pin_project! {
    /// 按单次同步 `poll` 与取消析构边界启用脱敏 panic 作用域的路由调用包装，消除 `CatchPanicLayer` 额外响应体装箱。
    pub(crate) struct SanitizedRouteFuture<F> {
        #[pin]
        inner: Option<F>,
    }

    impl<F> PinnedDrop for SanitizedRouteFuture<F> {
        fn drop(mut this: Pin<&mut Self>) {
            let _ = run_in_sanitized_panic_scope(|| {
                this.as_mut().project().inner.set(None);
            });
        }
    }
}

impl<F> SanitizedRouteFuture<F> {
    pub(crate) fn new(inner: F) -> Self {
        Self { inner: Some(inner) }
    }
}

impl<F> Future for SanitizedRouteFuture<F>
where
    F: Future<Output = Result<Response, std::convert::Infallible>>,
{
    type Output = Response;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(inner_pin) = self.as_mut().project().inner.as_pin_mut() else {
            return Poll::Ready(KastronError::internal("internal server error").into_response());
        };

        match run_in_sanitized_panic_scope(|| inner_pin.poll(cx)) {
            Ok(Poll::Ready(Ok(res))) => {
                self.project().inner.set(None);
                Poll::Ready(res)
            }
            Ok(Poll::Ready(Err(infallible))) => match infallible {},
            Ok(Poll::Pending) => Poll::Pending,
            Err(()) => {
                // 先在脱敏作用域内释放可能残留半状态的 Future，防止其析构再次触发未保护 panic。
                let _ = run_in_sanitized_panic_scope(|| {
                    self.as_mut().project().inner.set(None);
                });
                Poll::Ready(KastronError::internal("internal server error").into_response())
            }
        }
    }
}

/// 统一结构化错误类型。
///
/// 内部字段封装于单指针 `Box<KastronErrorInner>` 中，使成功热路径上的 `KastronResult<T>` 仅占 1 个指针宽度；
/// `IntoResponse` 不会直接序列化响应体，而是写入空占位体与 `KastronErrorMeta` extension，
/// 交由最外层在响应头提交前结合 `RequestId` 一次性渲染。
#[derive(Clone, Debug)]
pub struct KastronError(Box<KastronErrorInner>);

#[derive(Clone, Debug)]
struct KastronErrorInner {
    status: StatusCode,
    code: Cow<'static, str>,
    message: Cow<'static, str>,
    details: Option<Value>,
    www_authenticate: Option<HeaderValue>,
    retry_after: Option<HeaderValue>,
    allow: Option<HeaderValue>,
}

impl KastronError {
    pub fn new(
        status: StatusCode,
        code: impl Into<Cow<'static, str>>,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        let www_authenticate = if status == StatusCode::UNAUTHORIZED {
            Some(HeaderValue::from_static("Bearer"))
        } else {
            None
        };
        Self(Box::new(KastronErrorInner {
            status,
            code: code.into(),
            message: message.into(),
            details: None,
            www_authenticate,
            retry_after: None,
            allow: None,
        }))
    }

    pub fn bad_request(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    pub fn unauthorized(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    pub fn forbidden(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }

    pub fn not_found(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub fn method_not_allowed(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            message,
        )
    }

    pub fn request_timeout(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::REQUEST_TIMEOUT, "request_timeout", message)
    }

    pub fn conflict(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", message)
    }

    pub fn payload_too_large(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", message)
    }

    pub fn unsupported_media_type(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            message,
        )
    }

    pub fn unprocessable_entity(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unprocessable_entity",
            message,
        )
    }

    pub fn too_many_requests(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "too_many_requests", message)
    }

    pub fn internal(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }

    pub fn service_unavailable(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            message,
        )
    }

    pub fn gateway_timeout(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::GATEWAY_TIMEOUT, "gateway_timeout", message)
    }

    pub fn with_code(mut self, code: impl Into<Cow<'static, str>>) -> Self {
        self.0.code = code.into();
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.0.details = Some(details);
        self
    }

    pub fn with_www_authenticate(mut self, value: HeaderValue) -> Self {
        if is_valid_www_authenticate_value(&value) {
            self.0.www_authenticate = Some(value);
        } else {
            self.0.www_authenticate = Some(HeaderValue::from_static("Bearer"));
        }
        self
    }

    pub fn with_retry_after(mut self, value: HeaderValue) -> Self {
        self.0.retry_after = Some(value);
        self
    }

    pub fn with_allow(mut self, value: HeaderValue) -> Self {
        self.0.allow = Some(value);
        self
    }

    pub fn status(&self) -> StatusCode {
        self.0.status
    }

    pub fn code(&self) -> &str {
        &self.0.code
    }

    pub fn message(&self) -> &str {
        &self.0.message
    }

    pub fn details(&self) -> Option<&Value> {
        self.0.details.as_ref()
    }
}

impl fmt::Display for KastronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{} {}] {}",
            self.0.status.as_u16(),
            self.0.code,
            self.0.message
        )
    }
}

impl std::error::Error for KastronError {}

/// 挂载在占位响应 `Extensions` 上的两段式错误元数据。
#[derive(Clone, Debug)]
pub struct KastronErrorMeta {
    pub status: StatusCode,
    pub code: Cow<'static, str>,
    pub message: Cow<'static, str>,
    pub details: Option<Value>,
}

impl IntoResponse for KastronError {
    fn into_response(self) -> Response {
        let inner = *self.0;
        let mut res = Response::new(Body::empty());
        *res.status_mut() = inner.status;

        if let Some(val) = inner.www_authenticate {
            res.headers_mut().insert(header::WWW_AUTHENTICATE, val);
        } else if inner.status == StatusCode::UNAUTHORIZED {
            res.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(val) = inner.retry_after {
            res.headers_mut().insert(header::RETRY_AFTER, val);
        }
        if let Some(val) = inner.allow {
            res.headers_mut().insert(header::ALLOW, val);
        }

        res.extensions_mut().insert(KastronErrorMeta {
            status: inner.status,
            code: inner.code,
            message: inner.message,
            details: inner.details,
        });
        res
    }
}

/// 传给 `ErrorRenderer` 的只读渲染上下文。
pub struct ErrorRenderContext<'a> {
    meta: &'a KastronErrorMeta,
    request_id: Option<&'a RequestId>,
    method: &'a Method,
    raw_target: Option<&'a RawRequestTarget>,
    headers: &'a HeaderMap,
}

impl<'a> ErrorRenderContext<'a> {
    pub fn status(&self) -> StatusCode {
        self.meta.status
    }

    pub fn code(&self) -> &str {
        &self.meta.code
    }

    pub fn message(&self) -> &str {
        &self.meta.message
    }

    pub fn details(&self) -> Option<&Value> {
        self.meta.details.as_ref()
    }

    pub fn request_id(&self) -> Option<&'a RequestId> {
        self.request_id
    }

    pub fn method(&self) -> &'a Method {
        self.method
    }

    pub fn raw_target(&self) -> Option<&'a RawRequestTarget> {
        self.raw_target
    }

    pub fn response_headers(&self) -> &'a HeaderMap {
        self.headers
    }
}

/// 序列化后的错误负载。
#[derive(Clone, Debug)]
pub struct RenderedError {
    pub content_type: HeaderValue,
    pub body: Bytes,
    serialization_failed: bool,
}

impl RenderedError {
    pub fn new(content_type: HeaderValue, body: Bytes) -> Self {
        Self {
            content_type,
            body,
            serialization_failed: false,
        }
    }

    pub fn json<T: Serialize>(payload: &T) -> Self {
        match serde_json::to_vec(payload) {
            Ok(vec) => Self {
                content_type: HeaderValue::from_static("application/json"),
                body: Bytes::from(vec),
                serialization_failed: false,
            },
            Err(_) => Self::fallback_500(),
        }
    }

    pub fn is_serialization_failure(&self) -> bool {
        self.serialization_failed
    }

    pub(crate) fn fallback_500() -> Self {
        Self {
            content_type: HeaderValue::from_static("application/json"),
            body: Bytes::from_static(
                br#"{"error":{"code":"internal_error","message":"internal server error"}}"#,
            ),
            serialization_failed: true,
        }
    }
}

/// 可由宿主通过 `KastronAppBuilder::with_error_renderer` 替换的统一错误渲染器接口。
pub trait ErrorRenderer: Send + Sync + 'static {
    fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultJsonErrorRenderer;

#[derive(Serialize)]
struct DefaultErrorEnvelope<'a> {
    error: DefaultErrorBody<'a>,
}

#[derive(Serialize)]
struct DefaultErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Value>,
}

impl ErrorRenderer for DefaultJsonErrorRenderer {
    fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
        let envelope = DefaultErrorEnvelope {
            error: DefaultErrorBody {
                code: ctx.code(),
                message: ctx.message(),
                request_id: ctx.request_id().map(RequestId::as_str),
                details: ctx.details(),
            },
        };
        RenderedError::json(&envelope)
    }
}

fn ensure_valid_401_challenge(headers: &mut HeaderMap) {
    let all_valid = {
        let mut iter = headers.get_all(header::WWW_AUTHENTICATE).iter().peekable();
        iter.peek().is_some() && iter.all(is_valid_www_authenticate_value)
    };
    if !all_valid {
        headers.remove(header::WWW_AUTHENTICATE);
        headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
}

fn strip_stale_representation_headers(headers: &mut HeaderMap) {
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::CONTENT_ENCODING);
    headers.remove(header::CONTENT_RANGE);
    headers.remove(header::ETAG);
    headers.remove(header::TRAILER);
}

/// 统一出口对所有 `HEAD` 响应裁剪实际消息体，仅当原始响应体具有明确精确长度时保留 `Content-Length`，
/// 对未知长度流省略 `Content-Length`（RFC 9110 §8.6），且对 `size_hint()` panic 执行脱敏 500 回退。
fn strip_head_body_safely(
    res: Response,
    renderer: &dyn ErrorRenderer,
    method: &Method,
    request_id: Option<&RequestId>,
    raw_target: Option<&RawRequestTarget>,
) -> Response {
    let (mut parts, old_body) = res.into_parts();
    let pre_recorded = parts.extensions.remove::<OriginalHeadBodyExactLen>();
    let status = parts.status;
    let allows_content_length = !status.is_informational()
        && status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED;

    let exact_len_res = match pre_recorded {
        Some(OriginalHeadBodyExactLen(opt_len)) => Ok(opt_len),
        None => run_in_sanitized_panic_scope(|| old_body.size_hint().exact()),
    };

    let _ = run_in_sanitized_panic_scope(move || drop(old_body));

    match exact_len_res {
        Ok(Some(exact_len)) => {
            if allows_content_length
                && !parts.headers.contains_key(header::CONTENT_LENGTH)
                && !parts.headers.contains_key(header::TRANSFER_ENCODING)
            {
                if let Ok(len_val) = HeaderValue::from_str(&exact_len.to_string()) {
                    parts.headers.insert(header::CONTENT_LENGTH, len_val);
                }
            }
            Response::from_parts(parts, Body::empty())
        }
        Ok(None) => {
            // 未知长度流式响应若被中层误填非显式 0 之外情况，此处不补 Content-Length: 0。
            Response::from_parts(parts, Body::empty())
        }
        Err(()) => {
            let err_res = KastronError::internal("internal server error").into_response();
            finalize_response(err_res, renderer, method, request_id, raw_target)
        }
    }
}

/// 对携带 `KastronErrorMeta` 的占位响应执行一次性序列化，并在统一出口强制闭合 `401` challenge 与 `HEAD` 空体语义。
pub(crate) fn finalize_response(
    mut res: Response,
    renderer: &dyn ErrorRenderer,
    method: &Method,
    request_id: Option<&RequestId>,
    raw_target: Option<&RawRequestTarget>,
) -> Response {
    if let Some(req_id) = request_id {
        res.headers_mut()
            .insert(REQUEST_ID_HEADER, req_id.to_header_value());
    }

    let Some(meta) = res.extensions_mut().remove::<KastronErrorMeta>() else {
        if res.status() == StatusCode::UNAUTHORIZED {
            ensure_valid_401_challenge(res.headers_mut());
        }
        if *method == Method::HEAD {
            return strip_head_body_safely(res, renderer, method, request_id, raw_target);
        }
        return res;
    };

    let (mut parts, placeholder_body) = res.into_parts();
    let _ = run_in_sanitized_panic_scope(move || drop(placeholder_body));
    parts.extensions.remove::<OriginalHeadBodyExactLen>();
    parts.status = meta.status;

    strip_stale_representation_headers(&mut parts.headers);

    if parts.status == StatusCode::UNAUTHORIZED {
        ensure_valid_401_challenge(&mut parts.headers);
    }

    let ctx = ErrorRenderContext {
        meta: &meta,
        request_id,
        method,
        raw_target,
        headers: &parts.headers,
    };

    let rendered = match run_in_sanitized_panic_scope(|| renderer.render(&ctx)) {
        Ok(rendered) => {
            if rendered.serialization_failed {
                // `RenderedError::json` 序列化失败回退时同步将状态码覆写为 500，避免 4xx 状态配 500 负载。
                parts.status = StatusCode::INTERNAL_SERVER_ERROR;
            }
            rendered
        }
        Err(()) => {
            parts.status = StatusCode::INTERNAL_SERVER_ERROR;
            RenderedError::fallback_500()
        }
    };

    parts
        .headers
        .insert(header::CONTENT_TYPE, rendered.content_type);
    if let Ok(len_val) = HeaderValue::from_str(&rendered.body.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len_val);
    }

    let body = if *method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(rendered.body)
    };

    Response::from_parts(parts, body)
}

#[derive(Clone)]
pub struct ErrorRendererLayer {
    renderer: Arc<dyn ErrorRenderer>,
}

impl ErrorRendererLayer {
    pub fn new(renderer: Arc<dyn ErrorRenderer>) -> Self {
        Self { renderer }
    }
}

impl<S> Layer<S> for ErrorRendererLayer {
    type Service = ErrorRendererService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ErrorRendererService {
            inner,
            renderer: Arc::clone(&self.renderer),
        }
    }
}

#[derive(Clone)]
pub struct ErrorRendererService<S> {
    inner: S,
    renderer: Arc<dyn ErrorRenderer>,
}

impl<S, ReqBody> Service<Request<ReqBody>> for ErrorRendererService<S>
where
    S: Service<Request<ReqBody>, Response = Response>,
{
    type Response = Response;
    type Error = S::Error;
    type Future = ErrorRendererFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let method = req.method().clone();
        let request_id = req.extensions().get::<RequestId>().cloned();
        let raw_target = req.extensions().get::<RawRequestTarget>().cloned();
        let renderer = Arc::clone(&self.renderer);
        let future = self.inner.call(req);
        ErrorRendererFuture {
            future,
            renderer,
            method,
            request_id,
            raw_target,
        }
    }
}

pin_project! {
    pub struct ErrorRendererFuture<F> {
        #[pin]
        future: F,
        renderer: Arc<dyn ErrorRenderer>,
        method: Method,
        request_id: Option<RequestId>,
        raw_target: Option<RawRequestTarget>,
    }
}

impl<F, E> Future for ErrorRendererFuture<F>
where
    F: Future<Output = Result<Response, E>>,
{
    type Output = Result<Response, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let res = ready!(this.future.poll(cx))?;
        let finalized = finalize_response(
            res,
            this.renderer.as_ref(),
            this.method,
            this.request_id.as_ref(),
            this.raw_target.as_ref(),
        );
        Poll::Ready(Ok(finalized))
    }
}
