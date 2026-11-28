use std::convert::Infallible;
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tower::ServiceExt;

use crate::tests::{dummy_ok, read_json_response, req_builder};
use crate::{
    AccessPolicy, ApiOk, ErrorRenderContext, ErrorRenderer, FallbackSpec, KastronApp, KastronError,
    KastronResult, KastronServer, RawRequestTarget, RenderedError, ResponseBodyError, RouteSpec,
    StreamCancelGuard, install_sanitized_panic_hook,
};

const CHILD_ENV: &str = "KASTRON_STDERR_PROBE_CHILD";

struct CancelDropPanicker;

impl Drop for CancelDropPanicker {
    fn drop(&mut self) {
        panic!("SENTINEL_CANCEL_FUTURE_DROP_SECRET_9005");
    }
}

struct DoublePanicPayload;

impl Drop for DoublePanicPayload {
    fn drop(&mut self) {
        panic!("SENTINEL_DOUBLE_DROP_SECRET_DELTA_9004");
    }
}

struct PanickingStreamBody {
    emitted_first: bool,
}

impl HttpBody for PanickingStreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.emitted_first {
            self.emitted_first = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk-1")))));
        }
        panic!("SENTINEL_BODY_POLL_SECRET_GAMMA_9003");
    }
}

struct FallbackHeadSizeHintPanicBody;

impl HttpBody for FallbackHeadSizeHintPanicBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn size_hint(&self) -> http_body::SizeHint {
        panic!("SENTINEL_HEAD_SIZE_HINT_SECRET_9006");
    }
}

struct DelayedEndStreamPanicBody {
    emitted: bool,
}

impl HttpBody for DelayedEndStreamPanicBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.emitted {
            self.emitted = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"part-1")))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        if self.emitted {
            panic!("SENTINEL_END_STREAM_SECRET_9007");
        }
        false
    }
}

/// H2 验收：在真实独立子进程中捕获完整 `stdout`/`stderr`，验证：
/// 1. Handler、ErrorRenderer、响应体 `poll_frame` 与 `Drop` 二次 panic 的敏感负载绝不进入 `stderr`；
/// 2. Kastron 作用域外的普通 panic 依然透传宿主既有 panic hook。
#[tokio::test]
async fn panic_payloads_never_leak_to_stderr() {
    if std::env::var_os(CHILD_ENV).is_none() {
        let exe = std::env::current_exe().expect("test binary path");
        let output = Command::new(exe)
            .env(CHILD_ENV, "1")
            .arg("--exact")
            .arg("tests::core::transport_hardening::panic_payloads_never_leak_to_stderr")
            .arg("--nocapture")
            .output()
            .expect("spawn child test process");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child exited with {}: stdout={stdout}\nstderr={stderr}",
            output.status
        );

        for secret in [
            "SENTINEL_HANDLER_SECRET_ALPHA_9001",
            "SENTINEL_RENDERER_SECRET_BETA_9002",
            "SENTINEL_BODY_POLL_SECRET_GAMMA_9003",
            "SENTINEL_DOUBLE_DROP_SECRET_DELTA_9004",
            "SENTINEL_CANCEL_FUTURE_DROP_SECRET_9005",
            "SENTINEL_HEAD_SIZE_HINT_SECRET_9006",
            "SENTINEL_END_STREAM_SECRET_9007",
        ] {
            assert!(
                !stderr.contains(secret) && !stdout.contains(secret),
                "leaked secret {secret} in child output!\nstderr={stderr}"
            );
        }
        assert!(stderr.contains("kastron: panic intercepted and sanitized"));
        assert!(stderr.contains("OUTSIDE_KASTRON_SCOPE_MARKER_555"));
        return;
    }

    install_sanitized_panic_hook();

    struct SelectivePanickingRenderer;
    impl ErrorRenderer for SelectivePanickingRenderer {
        fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
            if ctx.code() == "trigger_renderer_panic" {
                panic!("SENTINEL_RENDERER_SECRET_BETA_9002");
            }
            crate::ErrorRenderer::render(&crate::DefaultJsonErrorRenderer, ctx)
        }
    }

    async fn panic_str_handler() -> ApiOk<Value> {
        panic!("SENTINEL_HANDLER_SECRET_ALPHA_9001");
    }

    async fn panic_drop_handler() -> ApiOk<Value> {
        std::panic::panic_any(DoublePanicPayload);
    }

    async fn panic_renderer_handler() -> KastronResult<ApiOk<Value>> {
        Err(KastronError::bad_request("bad").with_code("trigger_renderer_panic"))
    }

    async fn cancel_drop_panic_handler() -> ApiOk<Value> {
        let _guard = CancelDropPanicker;
        std::future::pending::<()>().await;
        ApiOk::new(json!({ "unreachable": true }))
    }

    let app = KastronApp::builder()
        .max_concurrency(2)
        .handler_header_timeout(Duration::from_millis(30))
        .with_error_renderer(SelectivePanickingRenderer)
        .route(
            RouteSpec::get("h_panic", "/panic-str", AccessPolicy::public()),
            panic_str_handler,
        )
        .route(
            RouteSpec::get("d_panic", "/panic-drop", AccessPolicy::public()),
            panic_drop_handler,
        )
        .route(
            RouteSpec::get("r_panic", "/panic-renderer", AccessPolicy::public()),
            panic_renderer_handler,
        )
        .route(
            RouteSpec::get("b_panic", "/panic-body", AccessPolicy::public()),
            || async {
                Response::new(Body::new(PanickingStreamBody {
                    emitted_first: false,
                }))
            },
        )
        .route(
            RouteSpec::get("c_panic", "/panic-cancel-drop", AccessPolicy::public()),
            cancel_drop_panic_handler,
        )
        .route(
            RouteSpec::get("es_panic", "/panic-end-stream", AccessPolicy::public()),
            || async { Response::new(Body::new(DelayedEndStreamPanicBody { emitted: false })) },
        )
        .fallback(
            FallbackSpec::new("fb_head_panic", AccessPolicy::public()),
            || async { Response::new(Body::new(FallbackHeadSizeHintPanicBody)) },
        )
        .build()
        .unwrap();

    // fallback HEAD 的自定义响应体 `size_hint()` panic 必须脱敏转为 500 且不泄露至 stderr
    let head_fb_req = req_builder()
        .method(http::Method::HEAD)
        .uri("/unmatched-head-fallback")
        .body(Body::empty())
        .unwrap();
    let head_fb_res = app.clone().oneshot(head_fb_req).await.unwrap();
    assert_eq!(head_fb_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        head_fb_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    // 提交后 `is_end_stream()` 抛出 panic 时不得返回 true 伪造正常完成，后续轮询必须报 `PolledAfterPanic`
    let es_req = req_builder()
        .uri("/panic-end-stream")
        .body(Body::empty())
        .unwrap();
    let es_err = app
        .clone()
        .oneshot(es_req)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap_err();
    assert!(matches!(es_err, ResponseBodyError::PolledAfterPanic));

    let cancel_req = req_builder()
        .uri("/panic-cancel-drop")
        .body(Body::empty())
        .unwrap();
    let (cancel_status, _, _) =
        read_json_response(app.clone().oneshot(cancel_req).await.unwrap()).await;
    assert_eq!(cancel_status, StatusCode::GATEWAY_TIMEOUT);

    for path in ["/panic-str", "/panic-drop", "/panic-renderer"] {
        let req = req_builder().uri(path).body(Body::empty()).unwrap();
        let (status, _, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    let req = req_builder()
        .uri("/panic-body")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let err = res.into_body().collect().await.unwrap_err();
    assert!(matches!(err, ResponseBodyError::PolledAfterPanic));
    assert_eq!(app.available_permits(), 2);
    assert!(app.cancelled_requests() >= 1);

    // 作用域外 panic 必须正常透传给先前 hook（子进程 stderr 将出现该非敏感标记）
    let outside = std::panic::catch_unwind(|| {
        panic!("OUTSIDE_KASTRON_SCOPE_MARKER_555");
    });
    assert!(outside.is_err());
}

/// H4 真实 TCP Keep-Alive 验收：含 `#fragment` 的非法 request-target 在 `http::Uri` 截断前被拦截返回 400，
/// 且同一 Keep-Alive 连接上紧随其后的 chunked 请求与带百分号编码 query 请求分帧完全正常。
#[tokio::test]
async fn tcp_wire_inspector_rejects_fragment_before_uri_truncation_across_keep_alive() {
    async fn echo_hook(
        target: RawRequestTarget,
        req: crate::RawRequest,
    ) -> KastronResult<ApiOk<Value>> {
        let body = req.into_limited_bytes(256).await?;
        Ok(ApiOk::new(json!({
            "raw": target.as_str(),
            "body_len": body.len(),
        })))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("hook_get", "/webhooks/stripe", AccessPolicy::public()),
            echo_hook,
        )
        .route(
            RouteSpec::post("hook_post", "/webhooks/stripe", AccessPolicy::public()),
            echo_hook,
        )
        .build()
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        KastronServer::new(listener, app)
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let mut conn = TcpStream::connect(addr).await.unwrap();

    // 1. 发送含 `#fragment` 的 origin-form 请求：若未在 wire 层留存会被 `http::Uri` 静默截断为 `/webhooks/stripe`
    conn.write_all(b"GET /webhooks/stripe#/../admin HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let (status_line_1, body_1) = read_single_http1_response(&mut conn).await;
    assert!(
        status_line_1.starts_with("HTTP/1.1 400"),
        "expected 400 for #fragment target, got {status_line_1}"
    );
    let json_1: Value = serde_json::from_slice(&body_1).unwrap();
    assert_eq!(json_1["error"]["code"], "bad_request");

    // 2. 同一 Keep-Alive 连接紧跟一个 chunked POST（请求体内容故意包含伪请求行 `#fake` 验证分帧免疫）
    let fake_payload = b"GET /#fake HTTP/1.1\r\n";
    let chunk_req = format!(
        "POST /webhooks/stripe?sig=AbC%2F1 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        fake_payload.len()
    );
    conn.write_all(chunk_req.as_bytes()).await.unwrap();
    conn.write_all(fake_payload).await.unwrap();
    conn.write_all(b"\r\n0\r\n\r\n").await.unwrap();

    let (status_line_2, body_2) = read_single_http1_response(&mut conn).await;
    assert!(
        status_line_2.starts_with("HTTP/1.1 200"),
        "got {status_line_2}"
    );
    let json_2: Value = serde_json::from_slice(&body_2).unwrap();
    assert_eq!(json_2["raw"], "/webhooks/stripe?sig=AbC%2F1");
    assert_eq!(json_2["body_len"], fake_payload.len());

    // 3. 同一连接第 3 个请求：合法查询串完好无损
    conn.write_all(
        b"GET /webhooks/stripe?z=2&a=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let (status_line_3, body_3) = read_single_http1_response(&mut conn).await;
    assert!(status_line_3.starts_with("HTTP/1.1 200"));
    let json_3: Value = serde_json::from_slice(&body_3).unwrap();
    assert_eq!(json_3["raw"], "/webhooks/stripe?z=2&a=1");

    drop(conn);
    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}

/// H6 + M1 + M2 综合验收：
/// 1. 客户端带缓冲 pipelined 输入断开流式连接时，服务端立即探测 EOF、取消上游任务、归还许可并记录 `cancelled`；
/// 2. 客户端不断连但流静默超过 `stream_idle_timeout` 时有界回收；
/// 3. 连接数/等待队列满时快速返回 `503 + Retry-After`；
/// 4. 慢 `ErrorRenderer` 受绝对截止时间约束且错误路径在响应构造完毕后释放许可。
#[tokio::test]
async fn stream_disconnect_idle_reclamation_bounded_admission_and_renderer_deadline_work() {
    let upstream_cancelled = Arc::new(AtomicBool::new(false));
    let stream_started = Arc::new(Notify::new());

    let cancel_flag_route = Arc::clone(&upstream_cancelled);
    let started_notify_route = Arc::clone(&stream_started);

    let app = KastronApp::builder()
        .max_concurrency(1)
        .max_wait_queue(0)
        .max_connections(1)
        .stream_idle_timeout(Duration::from_millis(120))
        .route(
            RouteSpec::get("silent_stream", "/silent-stream", AccessPolicy::public()),
            move || {
                let flag = Arc::clone(&cancel_flag_route);
                let started = Arc::clone(&started_notify_route);
                async move {
                    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
                    let _ = tx.send(Ok(Bytes::from_static(b"head-chunk\n"))).await;
                    let upstream = tokio::spawn(async move {
                        let _keep_tx = tx;
                        std::future::pending::<()>().await;
                    });
                    let flag_on_drop = Arc::clone(&flag);
                    let guard = StreamCancelGuard::new(move || {
                        upstream.abort();
                        flag_on_drop.store(true, Ordering::SeqCst);
                    });
                    started.notify_waiters();

                    let stream = futures_stream_from_rx(rx);
                    let mut res = Response::new(Body::from_stream(stream));
                    guard.attach_to_response(&mut res);
                    res
                }
            },
        )
        .route(
            RouteSpec::get("ping", "/ping", AccessPolicy::public()),
            dummy_ok,
        )
        .build()
        .unwrap();

    let app_obs = app.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        KastronServer::new(listener, app)
            .drain_timeout(Duration::from_millis(500))
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    // 1. 连接 1 打开静默流并故意附带 pipelined 第二请求字节（复现 Hyper read_buf 非空场景）
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(
        b"GET /silent-stream HTTP/1.1\r\nHost: localhost\r\n\r\nGET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await
    .unwrap();
    stream_started.notified().await;
    let mut head_buf = [0u8; 256];
    let n = c1.read(&mut head_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&head_buf[..n]).starts_with("HTTP/1.1 200"));
    assert_eq!(app_obs.available_permits(), 0);

    // 2. 此时 `max_connections == 1` 已满：新 TCP 连接必须快速收到 `503 + Retry-After: 1`
    let mut c_over = TcpStream::connect(addr).await.unwrap();
    c_over
        .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut over_buf = Vec::new();
    c_over.read_to_end(&mut over_buf).await.unwrap();
    let over_str = String::from_utf8_lossy(&over_buf);
    assert!(over_str.starts_with("HTTP/1.1 503"), "got {over_str}");
    assert!(over_str.to_ascii_lowercase().contains("retry-after: 1"));

    // 3. Tower 侧 `max_wait_queue == 0` 同样立即快速拒绝 `503 + Retry-After: 1`
    let fast_reject_req = req_builder().uri("/ping").body(Body::empty()).unwrap();
    let (status, headers, _) =
        read_json_response(app_obs.clone().oneshot(fast_reject_req).await.unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers.get(header::RETRY_AFTER).unwrap(), "1");

    // 4. 客户端断开连接 `c1`（此时距离 120ms stream_idle_timeout 尚远）：必须在极短时间内检测到 EOF、取消上游任务并归还许可！
    drop(c1);
    tokio::time::timeout(Duration::from_millis(80), async {
        loop {
            if upstream_cancelled.load(Ordering::SeqCst) && app_obs.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("pipelined disconnect must immediately cancel upstream task and release permit");
    assert!(app_obs.cancelled_requests() >= 1);

    // 5. 客户端保持连接不断开，静默流超过 `stream_idle_timeout` (120ms) 自动中止回收
    upstream_cancelled.store(false, Ordering::SeqCst);
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    c2.write_all(b"GET /silent-stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(400), async {
        loop {
            if upstream_cancelled.load(Ordering::SeqCst) && app_obs.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("silent stream must be reclaimed within stream_idle_timeout");
    drop(c2);

    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();

    // 6. M2：慢 ErrorRenderer 超越绝对截止时间时覆写为 504，且渲染期间未提前释放并发许可
    let saw_zero_permits_in_renderer = Arc::new(AtomicBool::new(false));
    let probe_flag = Arc::clone(&saw_zero_permits_in_renderer);
    let app_slot: Arc<std::sync::OnceLock<KastronApp>> = Arc::new(std::sync::OnceLock::new());
    let slot_for_renderer = Arc::clone(&app_slot);

    struct SlowCheckingRenderer {
        slot: Arc<std::sync::OnceLock<KastronApp>>,
        saw_held_permit: Arc<AtomicBool>,
    }
    impl ErrorRenderer for SlowCheckingRenderer {
        fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
            if ctx.code() == "bad_request" {
                if let Some(app) = self.slot.get() {
                    if app.available_permits() == 0 {
                        self.saw_held_permit.store(true, Ordering::SeqCst);
                    }
                }
                std::thread::sleep(Duration::from_millis(70));
            }
            crate::ErrorRenderer::render(&crate::DefaultJsonErrorRenderer, ctx)
        }
    }

    let deadline_app = KastronApp::builder()
        .max_concurrency(1)
        .handler_header_timeout(Duration::from_millis(40))
        .with_error_renderer(SlowCheckingRenderer {
            slot: slot_for_renderer,
            saw_held_permit: probe_flag,
        })
        .route(
            RouteSpec::get("err", "/err", AccessPolicy::public()),
            || async { Err::<ApiOk<Value>, _>(KastronError::bad_request("invalid")) },
        )
        .build()
        .unwrap();
    let _ = app_slot.set(deadline_app.clone());

    let req = req_builder().uri("/err").body(Body::empty()).unwrap();
    let (status, _, body) =
        read_json_response(deadline_app.clone().oneshot(req).await.unwrap()).await;
    assert!(saw_zero_permits_in_renderer.load(Ordering::SeqCst));
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(body["error"]["code"], "gateway_timeout");
    assert_eq!(deadline_app.available_permits(), 1);
}

fn futures_stream_from_rx<T>(
    rx: mpsc::Receiver<T>,
) -> impl futures_core::Stream<Item = T> + Send + 'static
where
    T: Send + 'static,
{
    struct RxStream<T>(mpsc::Receiver<T>);
    impl<T> futures_core::Stream for RxStream<T> {
        type Item = T;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }
    RxStream(rx)
}

async fn read_single_http1_response(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut header_bytes = Vec::new();
    let mut byte = [0u8; 1];
    while !header_bytes.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.unwrap();
        assert!(n > 0, "unexpected EOF while reading response headers");
        header_bytes.push(byte[0]);
    }
    let header_str = String::from_utf8(header_bytes).unwrap();
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap().to_owned();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap();
            }
        }
    }
    let mut body = vec![0u8; content_len];
    stream.read_exact(&mut body).await.unwrap();
    (status_line, body)
}
