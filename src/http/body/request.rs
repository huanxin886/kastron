use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{FromRequest, Request};
use bytes::{Buf, Bytes, BytesMut};
use futures_core::Stream;
use http::request::Parts;
use http::{HeaderMap, Method, Uri, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use pin_project_lite::pin_project;
use tokio::time::{Sleep, sleep};
use tower_layer::Layer;
use tower_service::Service;

use crate::auth::{VerifiedCaller, VerifiedCallerExt};
use crate::core::error::{KastronError, KastronResult};
use crate::core::types::{RawRequestTarget, RequestId, RouteId};

/// 默认全局请求体硬上限（1 MiB）。
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

/// 预分配请求体缓冲区时的单次上限（64 KiB），防止恶意客户端谎报超大 `Content-Length` 诱导瞬时内存放大。
const MAX_PREALLOC_BYTES: usize = 64 * 1024;

/// 由路由层注入的当前请求生效请求体硬上限。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EffectiveBodyLimit(pub usize);

const TRACKER_OK: u8 = 0;
const TRACKER_LIMIT_EXCEEDED: u8 = 1;
const TRACKER_IDLE_TIMEOUT: u8 = 2;

/// 追踪单次请求在读取请求体期间触发的超限或帧空闲超时，使原生提取器报错或提交前超限均可还原为精确结构化错误。
#[derive(Default)]
pub(crate) struct RequestBodyTracker {
    state: AtomicU8,
}

#[derive(Clone)]
pub(crate) struct RequestBodyTrackerExt(pub(crate) Arc<RequestBodyTracker>);

impl RequestBodyTracker {
    pub(crate) fn new_shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn mark_limit_exceeded(&self) {
        let _ = self.state.compare_exchange(
            TRACKER_OK,
            TRACKER_LIMIT_EXCEEDED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(crate) fn mark_idle_timeout(&self) {
        let _ = self.state.compare_exchange(
            TRACKER_OK,
            TRACKER_IDLE_TIMEOUT,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(crate) fn is_limit_exceeded(&self) -> bool {
        self.state.load(Ordering::Acquire) == TRACKER_LIMIT_EXCEEDED
    }

    pub(crate) fn is_idle_timeout(&self) -> bool {
        self.state.load(Ordering::Acquire) == TRACKER_IDLE_TIMEOUT
    }
}

/// 请求体底层读取错误，精确区分帧间空闲超时、硬上限超限与传输断开。
#[derive(Debug)]
pub enum RequestBodyError {
    IdleTimeout,
    LimitExceeded,
    Transport(String),
}

impl fmt::Display for RequestBodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdleTimeout => f.write_str("request body frame idle timeout exceeded"),
            Self::LimitExceeded => f.write_str("request body exceeds maximum allowed size"),
            Self::Transport(msg) => write!(f, "request body transport error: {msg}"),
        }
    }
}

impl std::error::Error for RequestBodyError {}

pub(crate) fn classify_body_error(err: &(dyn std::error::Error + 'static)) -> Option<KastronError> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(req_err) = e.downcast_ref::<RequestBodyError>() {
            return match req_err {
                RequestBodyError::IdleTimeout => {
                    Some(KastronError::request_timeout("request body read timed out"))
                }
                RequestBodyError::LimitExceeded => Some(KastronError::payload_too_large(
                    "request payload exceeds maximum allowed size",
                )),
                RequestBodyError::Transport(_) => None,
            };
        }
        if let Some(kastron_err) = e.downcast_ref::<KastronError>() {
            return Some(kastron_err.clone());
        }
        current = e.source();
    }
    None
}

/// 请求体帧间读空闲超时 Layer：当相邻有效数据帧间隔超过阈值时产生 `RequestBodyError::IdleTimeout`。
#[derive(Clone, Copy, Debug)]
pub struct RequestBodyTimeoutLayer {
    timeout: Duration,
}

impl RequestBodyTimeoutLayer {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl<S> Layer<S> for RequestBodyTimeoutLayer {
    type Service = RequestBodyTimeoutService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequestBodyTimeoutService {
            inner,
            timeout: self.timeout,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RequestBodyTimeoutService<S> {
    inner: S,
    timeout: Duration,
}

impl<S, B> Service<http::Request<B>> for RequestBodyTimeoutService<S>
where
    S: Service<http::Request<RequestBodyTimeoutBody<B>>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let timeout = self.timeout;
        self.inner
            .call(req.map(|body| RequestBodyTimeoutBody::new(body, timeout)))
    }
}

pin_project! {
    /// 仅在底层流处于 `Pending` 等待网络帧时挂载睡眠定时器的请求体包装。
    ///
    /// 对已启动的帧间计时器优先检查是否到期，一旦超时立即进入 `terminated` 终态，
    /// 防止慢速帧与定时器同时就绪时绕过超时判定。
    pub struct RequestBodyTimeoutBody<B> {
        timeout: Duration,
        #[pin]
        sleep: Option<Sleep>,
        #[pin]
        body: B,
        tracker: Option<Arc<RequestBodyTracker>>,
        terminated: bool,
    }
}

impl<B> RequestBodyTimeoutBody<B> {
    pub fn new(body: B, timeout: Duration) -> Self {
        Self {
            timeout,
            sleep: None,
            body,
            tracker: None,
            terminated: false,
        }
    }

    pub(crate) fn with_tracker(
        body: B,
        timeout: Duration,
        tracker: Arc<RequestBodyTracker>,
    ) -> Self {
        Self {
            timeout,
            sleep: None,
            body,
            tracker: Some(tracker),
            terminated: false,
        }
    }
}

impl<B> HttpBody for RequestBodyTimeoutBody<B>
where
    B: HttpBody,
    B::Data: Buf,
    B::Error: fmt::Display,
{
    type Data = B::Data;
    type Error = RequestBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.terminated {
            return Poll::Ready(None);
        }

        // 已启动的帧间计时器优先检查到期，避免定时器与迟到数据帧同拍就绪时放行超时数据。
        if let Some(sleep_pin) = this.sleep.as_mut().as_pin_mut() {
            if sleep_pin.poll(cx).is_ready() {
                this.sleep.set(None);
                *this.terminated = true;
                if let Some(tracker) = this.tracker.as_ref() {
                    tracker.mark_idle_timeout();
                }
                return Poll::Ready(Some(Err(RequestBodyError::IdleTimeout)));
            }
        }

        match this.body.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let should_reset = match frame.data_ref() {
                    Some(data) => data.remaining() > 0,
                    None => true,
                };
                if should_reset {
                    this.sleep.set(None);
                } else if this.sleep.is_none() {
                    this.sleep.set(Some(sleep(*this.timeout)));
                    let sleep_pin = this.sleep.as_mut().as_pin_mut().expect("sleep initialized");
                    if sleep_pin.poll(cx).is_ready() {
                        this.sleep.set(None);
                        *this.terminated = true;
                        if let Some(tracker) = this.tracker.as_ref() {
                            tracker.mark_idle_timeout();
                        }
                        return Poll::Ready(Some(Err(RequestBodyError::IdleTimeout)));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.sleep.set(None);
                *this.terminated = true;
                Poll::Ready(Some(Err(RequestBodyError::Transport(err.to_string()))))
            }
            Poll::Ready(None) => {
                this.sleep.set(None);
                *this.terminated = true;
                Poll::Ready(None)
            }
            Poll::Pending => {
                if this.sleep.is_none() {
                    this.sleep.set(Some(sleep(*this.timeout)));
                }
                let sleep_pin = this.sleep.as_mut().as_pin_mut().expect("sleep initialized");
                if sleep_pin.poll(cx).is_ready() {
                    this.sleep.set(None);
                    *this.terminated = true;
                    if let Some(tracker) = this.tracker.as_ref() {
                        tracker.mark_idle_timeout();
                    }
                    return Poll::Ready(Some(Err(RequestBodyError::IdleTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminated || self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.terminated {
            SizeHint::with_exact(0)
        } else {
            self.body.size_hint()
        }
    }
}

pin_project! {
    /// 在 `AuthGateService` 鉴权通过后统一包裹入站请求体的逐帧字节计数守卫，
    /// 确保提取原生 `axum::body::Body` / `Request` / `Bytes` 的 handler 同样无法绕过生效硬上限。
    pub(crate) struct HardLimitedRequestBody {
        #[pin]
        inner: Body,
        remaining: usize,
        tracker: Option<Arc<RequestBodyTracker>>,
        terminated: bool,
    }
}

impl HardLimitedRequestBody {
    pub(crate) fn new(inner: Body, limit: usize, tracker: Option<Arc<RequestBodyTracker>>) -> Self {
        Self {
            inner,
            remaining: limit,
            tracker,
            terminated: false,
        }
    }
}

impl HttpBody for HardLimitedRequestBody {
    type Data = Bytes;
    type Error = RequestBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.terminated {
            return Poll::Ready(None);
        }

        match ready!(this.inner.as_mut().poll_frame(cx)) {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > *this.remaining {
                        *this.terminated = true;
                        if let Some(tracker) = this.tracker.as_ref() {
                            tracker.mark_limit_exceeded();
                        }
                        return Poll::Ready(Some(Err(RequestBodyError::LimitExceeded)));
                    }
                    *this.remaining -= data.len();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Some(Err(axum_err)) => {
                *this.terminated = true;
                if let Some(classified) = classify_body_error(&axum_err) {
                    if classified.status() == http::StatusCode::REQUEST_TIMEOUT {
                        if let Some(tracker) = this.tracker.as_ref() {
                            tracker.mark_idle_timeout();
                        }
                        return Poll::Ready(Some(Err(RequestBodyError::IdleTimeout)));
                    }
                    if classified.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                        if let Some(tracker) = this.tracker.as_ref() {
                            tracker.mark_limit_exceeded();
                        }
                        return Poll::Ready(Some(Err(RequestBodyError::LimitExceeded)));
                    }
                }
                Poll::Ready(Some(Err(RequestBodyError::Transport(axum_err.to_string()))))
            }
            None => {
                *this.terminated = true;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminated || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.terminated {
            SizeHint::with_exact(0)
        } else {
            // 同时夹紧 `lower` 与 `upper` 至 `remaining`，保证 `lower <= upper` 以杜绝 `SizeHint::set_upper` 断言 panic。
            let inner_hint = self.inner.size_hint();
            let rem = self.remaining as u64;
            let mut hint = SizeHint::new();
            hint.set_lower(inner_hint.lower().min(rem));
            hint.set_upper(inner_hint.upper().map_or(rem, |u| u.min(rem)));
            hint
        }
    }
}

/// 校验 `Content-Length` 请求头合法性并与生效上限比对，在触碰请求体字节前快速拒绝超限定长负载。
pub(crate) fn parse_and_check_content_length(
    headers: &HeaderMap,
    limit: usize,
) -> KastronResult<Option<usize>> {
    // RFC 9112 §6.1：同时携带 `Transfer-Encoding` 与 `Content-Length` 易引发代理走私歧义，直接拒绝。
    if headers.contains_key(header::TRANSFER_ENCODING)
        && headers.contains_key(header::CONTENT_LENGTH)
    {
        return Err(KastronError::bad_request(
            "conflicting transfer-encoding and content-length headers",
        ));
    }

    let mut parsed_len: Option<u64> = None;
    for val in headers.get_all(header::CONTENT_LENGTH) {
        let s = val
            .to_str()
            .map_err(|_| KastronError::bad_request("invalid content-length header"))?
            .trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KastronError::bad_request("invalid content-length header"));
        }
        let n = s
            .parse::<u64>()
            .map_err(|_| KastronError::bad_request("invalid content-length header"))?;
        if let Some(prev) = parsed_len {
            if prev != n {
                return Err(KastronError::bad_request(
                    "conflicting content-length headers",
                ));
            }
        } else {
            parsed_len = Some(n);
        }
    }

    if let Some(len) = parsed_len {
        if len > limit as u64 {
            return Err(KastronError::payload_too_large(
                "request payload exceeds maximum allowed size",
            ));
        }
        return Ok(Some(len as usize));
    }

    Ok(None)
}

pin_project! {
    /// 按实际读取字节强制计数的受限请求体流，完整覆盖定长与未知长度 `Transfer-Encoding: chunked` 请求。
    pub struct LimitedBodyStream {
        #[pin]
        body: Body,
        remaining: usize,
        limit: usize,
        tracker: Option<Arc<RequestBodyTracker>>,
        terminated: bool,
        saw_trailers: bool,
    }
}

impl LimitedBodyStream {
    pub(crate) fn try_new(
        headers: &HeaderMap,
        body: Body,
        limit: usize,
        tracker: Option<Arc<RequestBodyTracker>>,
    ) -> KastronResult<Self> {
        let _ = parse_content_length_tracked(headers, limit, tracker.as_deref())?;
        Ok(Self {
            body,
            remaining: limit,
            limit,
            tracker,
            terminated: false,
            saw_trailers: false,
        })
    }

    pub fn effective_limit(&self) -> usize {
        self.limit
    }

    pub fn remaining_budget(&self) -> usize {
        self.remaining
    }

    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<KastronResult<Bytes>>> {
        let mut this = self.as_mut().project();
        if *this.terminated {
            return Poll::Ready(None);
        }

        loop {
            match ready!(this.body.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if frame.is_trailers() {
                        *this.saw_trailers = true;
                        continue;
                    }
                    if let Ok(data) = frame.into_data() {
                        if data.is_empty() {
                            continue;
                        }
                        if data.len() > *this.remaining {
                            *this.terminated = true;
                            if let Some(tracker) = this.tracker.as_ref() {
                                tracker.mark_limit_exceeded();
                            }
                            return Poll::Ready(Some(Err(KastronError::payload_too_large(
                                "request payload exceeds maximum allowed size",
                            ))));
                        }
                        *this.remaining -= data.len();
                        return Poll::Ready(Some(Ok(data)));
                    }
                }
                Some(Err(err)) => {
                    *this.terminated = true;
                    let kastron_err = classify_body_error(&err).unwrap_or_else(|| {
                        KastronError::bad_request("failed to read request body")
                    });
                    if kastron_err.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                        if let Some(tracker) = this.tracker.as_ref() {
                            tracker.mark_limit_exceeded();
                        }
                    } else if kastron_err.status() == http::StatusCode::REQUEST_TIMEOUT {
                        if let Some(tracker) = this.tracker.as_ref() {
                            tracker.mark_idle_timeout();
                        }
                    }
                    return Poll::Ready(Some(Err(kastron_err)));
                }
                None => {
                    *this.terminated = true;
                    return Poll::Ready(None);
                }
            }
        }
    }
}

impl Stream for LimitedBodyStream {
    type Item = KastronResult<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.poll_next_chunk(cx)
    }
}

impl HttpBody for LimitedBodyStream {
    type Data = Bytes;
    type Error = KastronError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match ready!(self.poll_next_chunk(cx)) {
            Some(Ok(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Some(Err(err)) => Poll::Ready(Some(Err(err))),
            None => Poll::Ready(None),
        }
    }
}

/// 在生效硬上限内收集完整请求体字节；单帧负载直接零拷贝返回原 `Bytes`。
pub(crate) async fn collect_limited_bytes(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    tracker: Option<Arc<RequestBodyTracker>>,
) -> KastronResult<Bytes> {
    let (bytes, _) = collect_limited_bytes_with_trailers(headers, body, limit, tracker).await?;
    Ok(bytes)
}

fn parse_content_length_tracked(
    headers: &HeaderMap,
    limit: usize,
    tracker: Option<&RequestBodyTracker>,
) -> KastronResult<Option<usize>> {
    parse_and_check_content_length(headers, limit).inspect_err(|err| {
        if err.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
            if let Some(t) = tracker {
                t.mark_limit_exceeded();
            }
        }
    })
}

/// 在生效硬上限内收集完整请求体字节，同时报告流中是否出现 HTTP Trailers 帧。
pub(crate) async fn collect_limited_bytes_with_trailers(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    tracker: Option<Arc<RequestBodyTracker>>,
) -> KastronResult<(Bytes, bool)> {
    let declared_len = parse_content_length_tracked(headers, limit, tracker.as_deref())?;
    let mut stream = LimitedBodyStream {
        body,
        remaining: limit,
        limit,
        tracker,
        terminated: false,
        saw_trailers: false,
    };

    let mut first_chunk: Option<Bytes> = None;
    let mut acc: Option<BytesMut> = None;

    while let Some(chunk_res) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await
    {
        let chunk = chunk_res?;
        if let Some(buf) = acc.as_mut() {
            buf.extend_from_slice(&chunk);
        } else if let Some(first) = first_chunk.take() {
            let cap = declared_len
                .unwrap_or(first.len() + chunk.len())
                .min(limit)
                .min(MAX_PREALLOC_BYTES)
                .max(first.len() + chunk.len());
            let mut buf = BytesMut::with_capacity(cap);
            buf.extend_from_slice(&first);
            buf.extend_from_slice(&chunk);
            acc = Some(buf);
        } else {
            first_chunk = Some(chunk);
        }
    }

    let bytes = if let Some(buf) = acc {
        buf.freeze()
    } else {
        first_chunk.unwrap_or_default()
    };
    Ok((bytes, stream.saw_trailers))
}

/// 受限原始请求封装（末位 `FromRequest` 提取器）。
///
/// 故意不暴露 `into_body()`，强制调用方只能通过 `into_limited_bytes` 或 `into_limited_stream`
/// 消费请求体，且传入上限只能收紧、绝不能突破全局或路由级硬上限。
pub struct RawRequest {
    parts: Parts,
    body: Body,
    hard_limit: usize,
    tracker: Option<Arc<RequestBodyTracker>>,
}

impl RawRequest {
    pub fn method(&self) -> &Method {
        &self.parts.method
    }

    pub fn uri(&self) -> &Uri {
        &self.parts.uri
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.parts.headers
    }

    pub fn extensions(&self) -> &http::Extensions {
        &self.parts.extensions
    }

    pub fn raw_target(&self) -> Option<&RawRequestTarget> {
        self.parts.extensions.get::<RawRequestTarget>()
    }

    pub fn caller(&self) -> Option<&VerifiedCaller> {
        self.parts
            .extensions
            .get::<VerifiedCallerExt>()
            .map(|ext| &ext.0)
    }

    pub fn route_id(&self) -> Option<&RouteId> {
        self.parts.extensions.get::<RouteId>()
    }

    pub fn request_id(&self) -> Option<&RequestId> {
        self.parts.extensions.get::<RequestId>()
    }

    pub fn effective_hard_limit(&self) -> usize {
        self.hard_limit
    }

    /// 在提交流式响应头前预检定长 `Content-Length` 是否超出收紧后的上限。
    pub fn check_content_length(&self, max_bytes: usize) -> KastronResult<Option<usize>> {
        let effective = max_bytes.min(self.hard_limit);
        parse_content_length_tracked(&self.parts.headers, effective, self.tracker.as_deref())
    }

    /// 读取完整原始字节（适用于先做 HMAC 原始字节验签、后解析业务负载的 Webhook 场景）。
    pub async fn into_limited_bytes(self, max_bytes: usize) -> KastronResult<Bytes> {
        let effective = max_bytes.min(self.hard_limit);
        collect_limited_bytes(&self.parts.headers, self.body, effective, self.tracker).await
    }

    /// 读取完整原始字节并返回流中是否出现 HTTP Trailers 帧（供不支持 chunked trailers 的网关显式拒收）。
    pub async fn into_limited_bytes_with_trailers(
        self,
        max_bytes: usize,
    ) -> KastronResult<(Bytes, bool)> {
        let effective = max_bytes.min(self.hard_limit);
        collect_limited_bytes_with_trailers(&self.parts.headers, self.body, effective, self.tracker)
            .await
    }

    /// 转为按实际读取字节计数的受限流；若收紧后的上限使定长请求超限，在响应头提交前立即返回 `Err(413)`。
    pub fn into_limited_stream(self, max_bytes: usize) -> KastronResult<LimitedBodyStream> {
        let effective = max_bytes.min(self.hard_limit);
        LimitedBodyStream::try_new(&self.parts.headers, self.body, effective, self.tracker)
    }
}

impl<S: Send + Sync> FromRequest<S> for RawRequest {
    type Rejection = KastronError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let hard_limit = req
            .extensions()
            .get::<EffectiveBodyLimit>()
            .map(|l| l.0)
            .unwrap_or(DEFAULT_MAX_BODY_BYTES);
        let tracker = req
            .extensions()
            .get::<RequestBodyTrackerExt>()
            .map(|ext| Arc::clone(&ext.0));
        let (parts, body) = req.into_parts();
        Ok(Self {
            parts,
            body,
            hard_limit,
            tracker,
        })
    }
}
