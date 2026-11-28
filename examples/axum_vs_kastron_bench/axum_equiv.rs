//! 与 Kastron M0 安全策略完全对等的原生 Axum 基准服务端入口与路由装配。

#[path = "axum_runtime.rs"]
mod axum_runtime;

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::future::Future;
use std::io::Write as _;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{FromRequest, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use bytes::Bytes;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};
use tower::ServiceExt;
use tower_service::Service;

use axum_runtime::axum_wire::{
    AxumWireInspector, AxumWireMeta, AxumWireTargetState, ConnSignal, MAX_INSPECT_HEADER_BYTES,
    sanitize_headers, validate_target_and_host,
};
use axum_runtime::{
    AxumPermitResponseBody, AxumTimedLimitedBody, AxumValidJson, BodyTracker, SanitizedAxumFuture,
    axum_json_error, check_content_length_upfront, install_axum_panic_hook,
};

pub const BENCH_TOKEN: &str = "bench-secret-token-2026";
pub use axum_runtime::MAX_BODY_BYTES;
pub const MAX_CONCURRENCY: usize = 1024;
const MAX_CONNECTIONS: usize = 4096;
const MAX_WAIT_QUEUE: usize = 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HANDLER_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
pub struct EchoReq {
    pub message: String,
    pub repeat: u8,
}

#[derive(Debug, Serialize)]
pub struct EchoResp {
    pub echoed: String,
    pub count: u8,
    pub caller: String,
}

pub fn validate_echo_payload(subject: &str, req: &EchoReq) -> Result<EchoResp, &'static str> {
    let char_len = req.message.chars().count();
    if !(1..=200).contains(&char_len) {
        return Err("message length must be between 1 and 200");
    }
    if !(1..=5).contains(&req.repeat) {
        return Err("repeat must be between 1 and 5");
    }
    let echoed = (0..req.repeat)
        .map(|_| req.message.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Ok(EchoResp {
        echoed,
        count: req.repeat,
        caller: subject.to_owned(),
    })
}

#[derive(Clone)]
struct AxumPolicyState {
    tokens: Arc<HashMap<String, Arc<str>>>,
}

#[derive(Clone)]
struct AxumCaller(Arc<str>);

fn next_req_id() -> HeaderValue {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    HeaderValue::from_str(&format!("req_{id:016x}")).expect("valid header")
}

#[derive(Clone)]
struct AxumEdgeService {
    router: Router,
    semaphore: Arc<Semaphore>,
    wait_queue: Arc<Semaphore>,
}

impl Service<Request<Incoming>> for AxumEdgeService {
    type Response = Response<AxumPermitResponseBody>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut req: Request<Incoming>) -> Self::Future {
        let router = self.router.clone();
        let semaphore = Arc::clone(&self.semaphore);
        let wait_queue = Arc::clone(&self.wait_queue);
        Box::pin(async move {
            let req_id = next_req_id();
            let meta = req.extensions_mut().remove::<AxumWireMeta>();
            let (wire_state, conn_signal) = match meta {
                Some(m) => (m.state, Some(m.conn_signal)),
                None => (
                    AxumWireTargetState::Rejected {
                        status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                        reason: "missing wire request target",
                        req_seq: None,
                    },
                    None,
                ),
            };
            let wire_req_seq = match &wire_state {
                AxumWireTargetState::Captured { req_seq, .. } => Some(*req_seq),
                AxumWireTargetState::Rejected { req_seq, .. } => *req_seq,
            };
            let req_seq = match validate_target_and_host(&mut req, wire_state) {
                Ok(seq) => seq,
                Err((status, reason)) => {
                    let code = if status == StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE {
                        "request_header_fields_too_large"
                    } else {
                        "bad_request"
                    };
                    let mut res = axum_json_error(status, code, reason);
                    res.headers_mut()
                        .insert(header::CONNECTION, HeaderValue::from_static("close"));
                    res.headers_mut().insert("x-request-id", req_id);
                    return Ok(res
                        .map(|b| AxumPermitResponseBody::new(b, None, conn_signal, wire_req_seq)));
                }
            };
            sanitize_headers(req.headers_mut());
            let tracker = Arc::new(BodyTracker::default());
            let tracker_for_body = Arc::clone(&tracker);
            let deadline = tokio::time::Instant::now() + HANDLER_HEADER_TIMEOUT;

            let exec = tokio::time::timeout_at(deadline, async {
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        let Ok(_w) = wait_queue.try_acquire() else {
                            let mut res = axum_json_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "service_unavailable",
                                "admission wait queue is full",
                            );
                            res.headers_mut()
                                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                            return Ok::<_, ()>((res, None));
                        };
                        semaphore.clone().acquire_owned().await.map_err(|_| ())?
                    }
                };
                let timed_req = req.map(|b| {
                    Body::new(AxumTimedLimitedBody {
                        inner: b,
                        sleep: None,
                        remaining: MAX_BODY_BYTES,
                        tracker: tracker_for_body,
                        terminated: false,
                    })
                });
                let mut res = SanitizedAxumFuture {
                    inner: Some(router.oneshot(timed_req)),
                }
                .await;
                if tokio::time::Instant::now() > deadline {
                    return Ok((
                        axum_json_error(
                            StatusCode::GATEWAY_TIMEOUT,
                            "gateway_timeout",
                            "response header deadline exceeded",
                        ),
                        Some(permit),
                    ));
                }
                if tracker.state() == 1 && res.status() != StatusCode::PAYLOAD_TOO_LARGE {
                    res = axum_json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "request payload exceeds maximum allowed size",
                    );
                } else if tracker.state() == 2 && res.status() != StatusCode::REQUEST_TIMEOUT {
                    res = axum_json_error(
                        StatusCode::REQUEST_TIMEOUT,
                        "request_timeout",
                        "request body read timed out",
                    );
                }
                Ok((res, Some(permit)))
            })
            .await;

            let (mut res, permit) = match exec {
                Ok(Ok((r, p))) => (r, p),
                Ok(Err(())) => (
                    axum_json_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "service_unavailable",
                        "server shutting down",
                    ),
                    None,
                ),
                Err(_) => (
                    axum_json_error(
                        StatusCode::GATEWAY_TIMEOUT,
                        "gateway_timeout",
                        "response header deadline exceeded",
                    ),
                    None,
                ),
            };
            if res.status() == StatusCode::UNAUTHORIZED
                && !res.headers().contains_key(header::WWW_AUTHENTICATE)
            {
                res.headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            res.headers_mut().insert("x-request-id", req_id);
            Ok(res.map(|b| AxumPermitResponseBody::new(b, permit, conn_signal, req_seq)))
        })
    }
}

async fn axum_auth_middleware(
    State(state): State<AxumPolicyState>,
    mut req: Request<Body>,
    next: axum::middleware::Next,
) -> Response {
    let Some(raw) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return axum_json_error(StatusCode::UNAUTHORIZED, "unauthorized", "missing token");
    };
    let prefix = "Bearer ";
    if raw.len() < prefix.len() || !raw[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return axum_json_error(StatusCode::UNAUTHORIZED, "unauthorized", "invalid scheme");
    }
    let token = raw[prefix.len()..].trim();
    let Some(subject) = state.tokens.get(token) else {
        return axum_json_error(StatusCode::UNAUTHORIZED, "unauthorized", "invalid token");
    };
    if let Err((status, code, msg)) = check_content_length_upfront(req.headers()) {
        return axum_json_error(status, code, msg);
    }
    req.extensions_mut().insert(AxumCaller(Arc::clone(subject)));
    next.run(req).await
}

async fn axum_echo(req: Request<Body>) -> Response {
    let caller = req
        .extensions()
        .get::<AxumCaller>()
        .map(|c| c.0.clone())
        .unwrap_or_else(|| Arc::from("anonymous"));
    let payload = match AxumValidJson::<EchoReq>::from_request(req, &()).await {
        Ok(AxumValidJson(p)) => p,
        Err(err_res) => return err_res,
    };
    match validate_echo_payload(&caller, &payload) {
        Ok(resp) => match serde_json::to_vec(&resp) {
            Ok(v) => {
                let mut res = Response::new(Body::from(Bytes::from(v)));
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                res
            }
            Err(_) => axum_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "encode failed",
            ),
        },
        Err(msg) => axum_json_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unprocessable_entity",
            msg,
        ),
    }
}

async fn axum_inspect_headers(headers: HeaderMap) -> Response {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in &headers {
        map.insert(
            k.as_str().to_owned(),
            v.to_str().unwrap_or("<non-utf8>").to_owned(),
        );
    }
    let body = serde_json::to_vec(&serde_json::json!({ "headers": map })).unwrap_or_default();
    let mut res = Response::new(Body::from(Bytes::from(body)));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    res
}

pub async fn serve_axum(shutdown_rx: oneshot::Receiver<()>) {
    install_axum_panic_hook();
    let mut tokens = HashMap::new();
    tokens.insert(BENCH_TOKEN.to_owned(), Arc::from("bench-client"));
    let state = AxumPolicyState {
        tokens: Arc::new(tokens),
    };

    let router = Router::new()
        .route("/api/v1/echo", post(axum_echo))
        .route("/api/v1/inspect-headers", get(axum_inspect_headers))
        .route_layer(axum::middleware::from_fn_with_state(
            state,
            axum_auth_middleware,
        ));

    let edge_svc = AxumEdgeService {
        router,
        semaphore: Arc::new(Semaphore::new(MAX_CONCURRENCY)),
        wait_queue: Arc::new(Semaphore::new(MAX_WAIT_QUEUE)),
    };
    let conn_sem = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    // 先构建全部路由与策略再绑定并打印 READY，确保 idle RSS 起点与 Kastron 完全一致。
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind axum");
    let addr = listener.local_addr().expect("local addr");
    println!("READY {addr}");
    let _ = std::io::stdout().flush();

    let mut rx = shutdown_rx;
    loop {
        tokio::select! {
            biased;
            _ = &mut rx => break,
            accept_res = listener.accept() => {
                let (stream, _) = match accept_res {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                let Ok(conn_permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let queue = Arc::new(Mutex::new(VecDeque::with_capacity(2)));
                let signal = Arc::new(ConnSignal::default());
                let inspector = AxumWireInspector::new(TokioIo::new(stream), Arc::clone(&queue), Arc::clone(&signal));
                let inner_svc = edge_svc.clone();
                let tagged = tower::service_fn(move |mut req: Request<Incoming>| {
                    let mut svc = inner_svc.clone();
                    let state = queue.lock().ok().and_then(|mut q| q.pop_front()).unwrap_or(
                        AxumWireTargetState::Rejected {
                            status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                            reason: "request headers exceeded wire inspector limit",
                            req_seq: None,
                        },
                    );
                    req.extensions_mut().insert(AxumWireMeta {
                        state,
                        conn_signal: Arc::clone(&signal),
                    });
                    svc.call(req)
                });
                let hyper_svc = TowerToHyperService::new(tagged);
                tokio::spawn(async move {
                    let _permit = conn_permit;
                    let mut builder = server_http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_READ_TIMEOUT)
                        .max_header_size(MAX_INSPECT_HEADER_BYTES)
                        .max_buf_size(MAX_INSPECT_HEADER_BYTES)
                        .keep_alive(true);
                    let _ = builder.serve_connection(inspector, hyper_svc).await;
                });
            }
        }
    }
}
