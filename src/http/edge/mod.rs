pub(crate) mod admission;
pub(crate) mod validation;

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::OriginalUri;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::header::CONNECTION;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body::Body as HttpBody;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tower_service::Service;

use crate::auth::{VerifiedCaller, VerifiedCallerExt};
use crate::core::error::{
    DefaultJsonErrorRenderer, ErrorRenderer, KastronError, KastronErrorMeta,
    OriginalHeadBodyExactLen, SanitizedRouteFuture, finalize_response,
    run_in_sanitized_panic_scope,
};
use crate::core::types::{
    RawRequestTarget, RequestId, RequestOutcomeStats, RequestOutcomeTracker, RouteId,
    RuntimeTelemetry,
};
use crate::http::body::response::{
    ConnInFlightSignal, ResponseLifecycleContext, WireTransferableLease,
};
use crate::http::body::{
    EffectiveBodyLimit, KastronResponseBody, RequestBodyTimeoutBody, RequestBodyTracker,
    RequestBodyTrackerExt, StreamCancelGuard,
};
use admission::{AdmissionController, AdmissionPermit};
use validation::{sanitize_request_headers_with_nominated, validate_inbound_target_and_host};

pub use validation::{
    ConnectionNominatedProtectedHeaders, sanitize_request_headers, validate_request_target,
};
pub(crate) use validation::{hex_val, is_ambiguous_dot_segment, is_rfc3986_pchar_unencoded};

#[derive(Clone)]
pub(crate) enum WireTargetState {
    Captured {
        raw_target_bytes: Bytes,
        req_seq: u64,
    },
    Rejected {
        status: StatusCode,
        reason: &'static str,
        req_seq: Option<u64>,
    },
}

/// 由 `KastronServer` 连接层无条件注入的请求目标捕获状态（Fail-Closed）。
#[derive(Clone)]
pub(crate) struct WireRequestMeta {
    pub(crate) state: WireTargetState,
    pub(crate) conn_signal: Arc<ConnInFlightSignal>,
}

/// 清除入站请求 `Extensions` 中可能由外层 Tower 中间件预置的 Kastron 上下文键，防止身份或原始 URI 污染。
fn purge_inbound_kastron_extensions(extensions: &mut http::Extensions) {
    extensions.remove::<OriginalUri>();
    extensions.remove::<RawRequestTarget>();
    extensions.remove::<RequestId>();
    extensions.remove::<RouteId>();
    extensions.remove::<VerifiedCaller>();
    extensions.remove::<VerifiedCallerExt>();
    extensions.remove::<EffectiveBodyLimit>();
    extensions.remove::<RequestBodyTrackerExt>();
    extensions.remove::<KastronErrorMeta>();
    extensions.remove::<OriginalHeadBodyExactLen>();
    extensions.remove::<ConnectionNominatedProtectedHeaders>();
    #[cfg(feature = "logging")]
    extensions.remove::<crate::logging::RequestLogContextExt>();
    #[cfg(feature = "reload")]
    extensions.remove::<crate::reload::SnapshotDrainSignal>();
}

pub(crate) struct EdgeRuntime {
    pub(crate) router: Router<()>,
    pub(crate) error_renderer: Arc<dyn ErrorRenderer>,
    pub(crate) admission: Arc<AdmissionController>,
    pub(crate) conn_semaphore: Arc<Semaphore>,
    pub(crate) body_read_timeout: Duration,
    pub(crate) handler_header_timeout: Duration,
    pub(crate) stream_idle_timeout: Duration,
    pub(crate) telemetry: Arc<RuntimeTelemetry>,
    pub(crate) version_telemetry: Option<Arc<RuntimeTelemetry>>,
}

/// 包裹在 `axum::Router` 最外侧的统一 Edge 接入服务。
#[derive(Clone)]
pub struct KastronService {
    pub(crate) runtime: Arc<EdgeRuntime>,
}

impl fmt::Debug for KastronService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KastronService")
            .field(
                "available_permits",
                &self.runtime.admission.available_permits(),
            )
            .field("stats", &self.runtime.telemetry.snapshot())
            .finish()
    }
}

impl KastronService {
    pub(crate) fn new(runtime: Arc<EdgeRuntime>) -> Self {
        Self { runtime }
    }

    pub fn available_permits(&self) -> usize {
        self.runtime.admission.available_permits()
    }

    pub fn effective_max_concurrency(&self) -> usize {
        self.runtime.admission.effective_max_concurrency()
    }

    pub fn available_connection_permits(&self) -> usize {
        self.runtime.conn_semaphore.available_permits()
    }

    pub fn stats(&self) -> RequestOutcomeStats {
        self.runtime.telemetry.snapshot()
    }

    #[cfg(feature = "reload")]
    pub(crate) fn version_stats(&self) -> RequestOutcomeStats {
        self.runtime
            .version_telemetry
            .as_ref()
            .unwrap_or(&self.runtime.telemetry)
            .snapshot()
    }

    pub fn completed_requests(&self) -> u64 {
        self.stats().completed
    }

    pub fn limit_exceeded_requests(&self) -> u64 {
        self.stats().limit_exceeded
    }

    pub fn cancelled_requests(&self) -> u64 {
        self.stats().cancelled
    }

    pub fn connection_errors(&self) -> u64 {
        self.stats().connection_errors
    }
}

impl<B> Service<Request<B>> for KastronService
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: fmt::Display + Send + Sync + 'static,
{
    type Response = Response<KastronResponseBody<Body, ()>>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let runtime = Arc::clone(&self.runtime);
        #[cfg(feature = "reload")]
        {
            call_edge_with_lease(runtime, req, (), None)
        }
        #[cfg(not(feature = "reload"))]
        {
            call_edge_with_lease(runtime, req, ())
        }
    }
}

pub(crate) type EdgeServiceFuture<L> = Pin<
    Box<dyn Future<Output = Result<Response<KastronResponseBody<Body, L>>, Infallible>> + Send>,
>;

pub(crate) fn call_edge_with_lease<B, L>(
    runtime: Arc<EdgeRuntime>,
    mut req: Request<B>,
    mut lease: L,
    #[cfg(feature = "reload")] drain_signal: Option<crate::reload::SnapshotDrainSignal>,
) -> EdgeServiceFuture<L>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: fmt::Display + Send + Sync + 'static,
    L: WireTransferableLease,
{
    Box::pin(async move {
        let outcome = RequestOutcomeTracker::new(
            Arc::clone(&runtime.telemetry),
            runtime.version_telemetry.clone(),
        );
        let now = tokio::time::Instant::now();
        let header_deadline = now
            .checked_add(runtime.handler_header_timeout)
            .unwrap_or(now);

        let method = req.method().clone();
        let request_id = RequestId::generate();
        #[cfg(feature = "logging")]
        let log_ctx = crate::logging::RequestLogContext::new_if_enabled(&request_id, &method, now);

        let wire_meta = req.extensions_mut().remove::<WireRequestMeta>();
        purge_inbound_kastron_extensions(req.extensions_mut());

        let (wire_target_bytes, conn_signal, conn_req_seq) = match wire_meta {
            Some(WireRequestMeta {
                state:
                    WireTargetState::Captured {
                        raw_target_bytes,
                        req_seq,
                    },
                conn_signal,
            }) => (Some(raw_target_bytes), Some(conn_signal), Some(req_seq)),
            Some(WireRequestMeta {
                state:
                    WireTargetState::Rejected {
                        status,
                        reason,
                        req_seq,
                    },
                conn_signal,
            }) => {
                let code = if status == StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE {
                    "request_header_fields_too_large"
                } else {
                    "bad_request"
                };
                let placeholder = KastronError::new(status, code, reason).into_response();
                let renderer =
                    select_error_renderer(header_deadline, runtime.error_renderer.as_ref());
                let mut rendered =
                    finalize_response(placeholder, renderer, &method, Some(&request_id), None);
                rendered
                    .headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
                let conn_req = req_seq.map(|seq| {
                    if let Some(wire_lease) = lease.take_for_wire() {
                        conn_signal.attach_request_lease(
                            seq,
                            wire_lease,
                            false,
                            method == Method::HEAD,
                        );
                    }
                    (conn_signal, seq)
                });
                #[cfg(feature = "logging")]
                let log_guard =
                    crate::logging::commit_headers_and_arm_body(log_ctx, rendered.status());
                #[cfg(not(feature = "logging"))]
                let log_guard = ();
                return Ok(rendered.map(|b| {
                    KastronResponseBody::with_lease_and_context(
                        b,
                        lease,
                        None,
                        Some(ResponseLifecycleContext {
                            outcome,
                            body_tracker: None,
                            abort_on_body_limit: false,
                            abort_on_drain_cancel: false,
                            stream_idle_timeout: Some(runtime.stream_idle_timeout),
                            cancel_guard: None,
                            conn_req,
                            pre_probed_end_stream: None,
                            log_guard,
                        }),
                    )
                }));
            }
            None => (None, None, None),
        };

        let conn_req = match (&conn_signal, conn_req_seq) {
            (Some(sig), Some(seq)) => Some((Arc::clone(sig), seq)),
            _ => None,
        };

        // 1. 校验请求目标（含 `#` 拦截与 RFC 3986 path/query 校验）与 HTTP/1.1 `Host` 唯一性。
        let raw_target = match validate_inbound_target_and_host(&mut req, wire_target_bytes) {
            Ok(target) => target,
            Err(reason) => {
                let placeholder = KastronError::bad_request(reason).into_response();
                let renderer =
                    select_error_renderer(header_deadline, runtime.error_renderer.as_ref());
                let rendered =
                    finalize_response(placeholder, renderer, &method, Some(&request_id), None);
                if let Some((sig, seq)) = conn_req.as_ref() {
                    if let Some(wire_lease) = lease.take_for_wire() {
                        sig.attach_request_lease(*seq, wire_lease, false, method == Method::HEAD);
                    }
                }
                #[cfg(feature = "logging")]
                let log_guard =
                    crate::logging::commit_headers_and_arm_body(log_ctx, rendered.status());
                #[cfg(not(feature = "logging"))]
                let log_guard = ();
                return Ok(rendered.map(|b| {
                    KastronResponseBody::with_lease_and_context(
                        b,
                        lease,
                        None,
                        Some(ResponseLifecycleContext {
                            outcome,
                            body_tracker: None,
                            abort_on_body_limit: false,
                            abort_on_drain_cancel: false,
                            stream_idle_timeout: Some(runtime.stream_idle_timeout),
                            cancel_guard: None,
                            conn_req,
                            pre_probed_end_stream: None,
                            log_guard,
                        }),
                    )
                }));
            }
        };

        let original_uri = OriginalUri(req.uri().clone());

        // 2. 剥离 `x-kastron-*`、扩展代理身份与客户端 IP 转发头及 `Connection` 关联逐跳头，
        // 并将被 `Connection` 点名但为分帧保留的受保护头记录为只读元数据供下游网关完整剥离。
        let nominated_protected = sanitize_request_headers_with_nominated(req.headers_mut());
        if !nominated_protected.is_empty() {
            req.extensions_mut().insert(nominated_protected);
        }

        // 3. 重建完全受信的请求上下文扩展。
        let body_tracker = RequestBodyTracker::new_shared();
        req.extensions_mut().insert(raw_target.clone());
        req.extensions_mut().insert(original_uri);
        req.extensions_mut().insert(request_id.clone());
        req.extensions_mut()
            .insert(RequestBodyTrackerExt(Arc::clone(&body_tracker)));
        #[cfg(feature = "logging")]
        if let Some(ctx) = &log_ctx {
            req.extensions_mut()
                .insert(crate::logging::RequestLogContextExt(Arc::clone(ctx)));
        }
        #[cfg(feature = "reload")]
        let mut pre_commit_drain_cancel = drain_signal.clone();
        #[cfg(feature = "reload")]
        if let Some(sig) = drain_signal {
            req.extensions_mut().insert(sig);
        }

        // 4. 将并发许可保存在 `timeout_at` 外部，确保任何错误或超时路径都在最终响应构造完毕后才释放许可。
        let mut held_permit: Option<AdmissionPermit> = None;

        let dispatch_fut = async {
            let permit = runtime.admission.acquire().await?;
            held_permit = Some(permit);

            let timed_req = req.map(|inner_body| {
                Body::new(RequestBodyTimeoutBody::with_tracker(
                    inner_body,
                    runtime.body_read_timeout,
                    Arc::clone(&body_tracker),
                ))
            });

            let router_clone = runtime.router.clone();
            let raw_res = SanitizedRouteFuture::new(router_clone.oneshot(timed_req)).await;

            // 记录超限是否发生在响应头提交前：提交前超限已转为确定性错误响应，即使渲染失败回退 500 也不应中止该错误体。
            let pre_commit_limit = body_tracker.is_limit_exceeded();
            let pre_commit_idle = body_tracker.is_idle_timeout();

            let mut checked_res =
                if pre_commit_limit && raw_res.status() != StatusCode::PAYLOAD_TOO_LARGE {
                    KastronError::payload_too_large("request payload exceeds maximum allowed size")
                        .into_response()
                } else if pre_commit_idle && raw_res.status() != StatusCode::REQUEST_TIMEOUT {
                    KastronError::request_timeout("request body read timed out").into_response()
                } else {
                    raw_res
                };

            // 提交前对非错误响应体预探一次元数据并复用 `is_end_stream` 结果，若抛出 panic 则转为脱敏 500。
            let mut pre_probed_end_stream: Option<bool> = None;
            if checked_res.extensions().get::<KastronErrorMeta>().is_none() {
                let meta_probe = run_in_sanitized_panic_scope(|| {
                    let empty = checked_res.body().is_end_stream();
                    let _ = checked_res.body().size_hint();
                    empty
                });
                match meta_probe {
                    Ok(empty) => {
                        if method != Method::HEAD {
                            pre_probed_end_stream = Some(empty);
                        }
                    }
                    Err(()) => {
                        let _ = run_in_sanitized_panic_scope(move || drop(checked_res));
                        checked_res =
                            KastronError::internal("internal server error").into_response();
                    }
                }
            }

            let is_pre_selected_error =
                checked_res.extensions().get::<KastronErrorMeta>().is_some()
                    || pre_commit_limit
                    || pre_commit_idle;

            if tokio::time::Instant::now() > header_deadline
                && !pre_commit_limit
                && !pre_commit_idle
            {
                let _ = run_in_sanitized_panic_scope(move || drop(checked_res));
                return Ok::<_, KastronError>(None);
            }

            let renderer = select_error_renderer(header_deadline, runtime.error_renderer.as_ref());
            let finalized = finalize_response(
                checked_res,
                renderer,
                &method,
                Some(&request_id),
                Some(&raw_target),
            );

            if tokio::time::Instant::now() > header_deadline
                && !pre_commit_limit
                && !pre_commit_idle
            {
                let _ = run_in_sanitized_panic_scope(move || drop(finalized));
                return Ok::<_, KastronError>(None);
            }

            Ok::<_, KastronError>(Some((
                finalized,
                is_pre_selected_error,
                pre_probed_end_stream,
            )))
        };

        #[cfg(feature = "reload")]
        let execution = tokio::time::timeout_at(header_deadline, async {
            if let Some(sig) = pre_commit_drain_cancel.as_mut() {
                tokio::select! {
                    biased;
                    _ = sig.cancelled() => Err(
                        KastronError::service_unavailable("snapshot drain timeout exceeded")
                            .with_retry_after(HeaderValue::from_static("1")),
                    ),
                    res = dispatch_fut => res,
                }
            } else {
                dispatch_fut.await
            }
        })
        .await;

        #[cfg(not(feature = "reload"))]
        let execution = tokio::time::timeout_at(header_deadline, dispatch_fut).await;

        let (mut finalized, is_selected_error, pre_probed_end_stream) = match execution {
            Ok(Ok(Some((res, is_err, probed)))) => (res, is_err, probed),
            Ok(Ok(None)) => {
                let rendered = finalize_response(
                    KastronError::gateway_timeout("response header deadline exceeded")
                        .into_response(),
                    &DefaultJsonErrorRenderer,
                    &method,
                    Some(&request_id),
                    Some(&raw_target),
                );
                (rendered, true, None)
            }
            Ok(Err(early_err)) => {
                let renderer: &dyn ErrorRenderer =
                    if early_err.status() == StatusCode::SERVICE_UNAVAILABLE {
                        &DefaultJsonErrorRenderer
                    } else {
                        select_error_renderer(header_deadline, runtime.error_renderer.as_ref())
                    };
                let rendered = finalize_response(
                    early_err.into_response(),
                    renderer,
                    &method,
                    Some(&request_id),
                    Some(&raw_target),
                );
                (rendered, true, None)
            }
            Err(_elapsed) => {
                if body_tracker.is_limit_exceeded() {
                    let rendered = finalize_response(
                        KastronError::payload_too_large(
                            "request payload exceeds maximum allowed size",
                        )
                        .into_response(),
                        &DefaultJsonErrorRenderer,
                        &method,
                        Some(&request_id),
                        Some(&raw_target),
                    );
                    (rendered, true, None)
                } else if body_tracker.is_idle_timeout() {
                    let rendered = finalize_response(
                        KastronError::request_timeout("request body read timed out")
                            .into_response(),
                        &DefaultJsonErrorRenderer,
                        &method,
                        Some(&request_id),
                        Some(&raw_target),
                    );
                    (rendered, true, None)
                } else {
                    let rendered = finalize_response(
                        KastronError::gateway_timeout("response header deadline exceeded")
                            .into_response(),
                        &DefaultJsonErrorRenderer,
                        &method,
                        Some(&request_id),
                        Some(&raw_target),
                    );
                    (rendered, true, None)
                }
            }
        };

        let is_upgrade = finalized.status() == StatusCode::SWITCHING_PROTOCOLS
            || (method == Method::CONNECT && finalized.status().is_success());
        if is_upgrade {
            // 在提交 101/CONNECT 响应给 Hyper 前原子将当前请求租约移交至连接 I/O，持续持有至升级连接关闭。
            if let Some(sig) = conn_signal.as_ref() {
                if let Some(wire_lease) = lease.take_for_wire() {
                    sig.attach_upgrade_lease(wire_lease);
                }
                sig.mark_upgraded();
            }
        } else if let Some((sig, seq)) = conn_req.as_ref() {
            // 非升级响应将活跃租约移交至连接写路径，在真实 `poll_flush` 写出完整帧或连接中止前持续持有并感知快照强取消。
            if let Some(wire_lease) = lease.take_for_wire() {
                sig.attach_request_lease(
                    *seq,
                    wire_lease,
                    !is_selected_error,
                    method == Method::HEAD,
                );
            }
        }

        let cancel_guard = finalized.extensions_mut().remove::<StreamCancelGuard>();
        #[cfg(feature = "logging")]
        let log_guard = crate::logging::commit_headers_and_arm_body(log_ctx, finalized.status());
        #[cfg(not(feature = "logging"))]
        let log_guard = ();

        Ok(finalized.map(|body| {
            KastronResponseBody::with_lease_and_context(
                body,
                lease,
                held_permit,
                Some(ResponseLifecycleContext {
                    outcome,
                    body_tracker: Some(body_tracker),
                    abort_on_body_limit: !is_selected_error,
                    abort_on_drain_cancel: !is_selected_error,
                    stream_idle_timeout: Some(runtime.stream_idle_timeout),
                    cancel_guard,
                    conn_req,
                    pre_probed_end_stream,
                    log_guard,
                }),
            )
        }))
    })
}

/// 当热发布器正在停机且当前活跃快照已置 `RETIRED_BIT` 时，直接返回确定性 `503 Service Unavailable`，
/// 绝不将请求放入已停机的旧模块或旧路由。
#[cfg(feature = "reload")]
pub(crate) fn call_shutting_down_response<B, L>(
    runtime: Arc<EdgeRuntime>,
    mut req: Request<B>,
    noop_lease: L,
) -> EdgeServiceFuture<L>
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: fmt::Display + Send + Sync + 'static,
    L: WireTransferableLease,
{
    Box::pin(async move {
        let outcome = RequestOutcomeTracker::new(
            Arc::clone(&runtime.telemetry),
            runtime.version_telemetry.clone(),
        );
        let method = req.method().clone();
        let request_id = RequestId::generate();
        let wire_meta = req.extensions_mut().remove::<WireRequestMeta>();
        let conn_req = wire_meta.and_then(|meta| match meta.state {
            WireTargetState::Captured { req_seq, .. } => Some((meta.conn_signal, req_seq)),
            WireTargetState::Rejected { req_seq, .. } => req_seq.map(|seq| (meta.conn_signal, seq)),
        });

        let placeholder = KastronError::service_unavailable("server is shutting down")
            .with_retry_after(HeaderValue::from_static("1"))
            .into_response();
        let rendered = finalize_response(
            placeholder,
            &DefaultJsonErrorRenderer,
            &method,
            Some(&request_id),
            None,
        );
        #[cfg(feature = "logging")]
        let log_guard = {
            let log_ctx = crate::logging::RequestLogContext::new_if_enabled(
                &request_id,
                &method,
                tokio::time::Instant::now(),
            );
            crate::logging::commit_headers_and_arm_body(log_ctx, rendered.status())
        };
        #[cfg(not(feature = "logging"))]
        let log_guard = ();

        Ok(rendered.map(|body| {
            KastronResponseBody::with_lease_and_context(
                body,
                noop_lease,
                None,
                Some(ResponseLifecycleContext {
                    outcome,
                    body_tracker: None,
                    abort_on_body_limit: false,
                    abort_on_drain_cancel: false,
                    stream_idle_timeout: Some(runtime.stream_idle_timeout),
                    cancel_guard: None,
                    conn_req,
                    pre_probed_end_stream: None,
                    log_guard,
                }),
            )
        }))
    })
}

fn select_error_renderer(
    header_deadline: tokio::time::Instant,
    configured: &dyn ErrorRenderer,
) -> &dyn ErrorRenderer {
    if tokio::time::Instant::now() > header_deadline {
        &DefaultJsonErrorRenderer
    } else {
        configured
    }
}
