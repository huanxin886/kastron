use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures_core::Stream;
use http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tower::ServiceExt;

use crate::tests::{ChunkedSimBody, dummy_ok, read_json_response, req_builder};
use crate::{
    AccessPolicy, ApiOk, ErrorRenderContext, ErrorRenderer, KastronApp, KastronResult,
    KastronServer, RawRequest, RenderedError, ResponseBodyError, RouteSpec, StaticTokenVerifier,
};

/// High-1 回归：响应先于请求体 drain 结束（如 chunked 或分包定长请求命中 401 短路）时，
/// 单调序号协调器不会错误锁死同 Keep-Alive 连接上的后续正常请求。
#[tokio::test]
async fn keep_alive_never_deadlocks_when_response_completes_before_request_body_drains() {
    let verifier = StaticTokenVerifier::bearer("bearer").with_token("secret", "alice");
    let app = KastronApp::builder()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::post("prot_post", "/protected", AccessPolicy::protected("bearer")),
            dummy_ok,
        )
        .route(
            RouteSpec::get("ping", "/ping", AccessPolicy::public()),
            dummy_ok,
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

    // 1. 未认证发送 chunked POST：AuthGate 未读体直接返回 401，Hyper 随后 drain 剩余 chunk
    conn.write_all(
        b"POST /protected HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let (status_1, _) = read_http1_resp(&mut conn).await;
    assert!(status_1.starts_with("HTTP/1.1 401"), "got {status_1}");

    // 2. 同一连接再发送 >4KiB（超过单次临时读块 4096B）定长未认证 POST：响应先于剩余已缓冲请求体 drain 完成
    let body_6k = vec![b'a'; 6000];
    let mut req_2 = format!(
        "POST /protected HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        body_6k.len()
    )
    .into_bytes();
    req_2.extend_from_slice(&body_6k);
    conn.write_all(&req_2).await.unwrap();
    let (status_2, _) = read_http1_resp(&mut conn).await;
    assert!(status_2.starts_with("HTTP/1.1 401"), "got {status_2}");

    // 3. 同一 Keep-Alive 连接发送第 3 个请求：必须在极短时间内正常返回 200 OK，绝不死锁
    conn.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (status_3, body_3) =
        tokio::time::timeout(Duration::from_millis(300), read_http1_resp(&mut conn))
            .await
            .expect("subsequent keep-alive request must not deadlock");
    assert!(status_3.starts_with("HTTP/1.1 200"));
    let parsed: Value = serde_json::from_slice(&body_3).unwrap();
    assert_eq!(parsed["ok"], true);

    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}

/// High-2 & High-3 回归：
/// 1. 普通请求携带 `Upgrade` 头未升级 101 时不逃逸后续请求的 `#fragment` 检查；
/// 2. 4KiB..16KiB 长 chunk extension 不逃逸后续请求的 `#fragment` 检查；
/// 3. >64KiB 请求头带 `#fragment` 绝不回退截断后的 `req.uri()` 放行 200；
/// 4. `Transfer-Encoding` + `Content-Length`（含非法 CL 值与 `#fragment`）一律在连接层拦截返回 400。
#[tokio::test]
async fn wire_inspector_closes_passthrough_escapes_and_rejects_te_cl_smuggling() {
    async fn echo_post(req: RawRequest) -> KastronResult<ApiOk<Value>> {
        let b = req.into_limited_bytes(1024).await?;
        Ok(ApiOk::new(json!({ "len": b.len() })))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("ping", "/ping", AccessPolicy::public()),
            dummy_ok,
        )
        .route(
            RouteSpec::post("echo", "/echo", AccessPolicy::public()),
            echo_post,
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

    // 场景 A：携带 `Upgrade: foo` 返回 200 后，同连接后续 `#fragment` 仍被拦截返回 400
    {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(
            b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, upgrade\r\nUpgrade: foo\r\n\r\n",
        )
        .await
        .unwrap();
        let (st1, _) = read_http1_resp(&mut conn).await;
        assert!(st1.starts_with("HTTP/1.1 200"), "got {st1}");

        conn.write_all(
            b"GET /ping#bypass HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let (st2, _) = read_http1_resp(&mut conn).await;
        assert!(
            st2.starts_with("HTTP/1.1 400"),
            "expected 400 after non-101 Upgrade request, got {st2}"
        );
    }

    // 场景 B：8 KiB chunk extension 请求后，同连接后续 `#fragment` 仍被拦截返回 400
    {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        let ext_8k = "x".repeat(8192);
        let req1 = format!(
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3;ext={ext_8k}\r\nabc\r\n0\r\n\r\n"
        );
        conn.write_all(req1.as_bytes()).await.unwrap();
        let (st1, _) = read_http1_resp(&mut conn).await;
        assert!(st1.starts_with("HTTP/1.1 200"), "got {st1}");

        conn.write_all(
            b"GET /ping#after_chunk_ext HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let (st2, _) = read_http1_resp(&mut conn).await;
        assert!(
            st2.starts_with("HTTP/1.1 400"),
            "expected 400 after 8KiB chunk-ext request, got {st2}"
        );
    }

    // 场景 C：拆清 64 KiB 两侧边界与 `#fragment` 独立断言
    // C1：<= 64 KiB 合法大小大请求头（无 `#fragment`）返回 200 OK
    {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        let ok_big_val = "v".repeat(56 * 1024);
        let req_ok = format!(
            "GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Large: {ok_big_val}\r\n\r\n"
        );
        conn.write_all(req_ok.as_bytes()).await.unwrap();
        let (st, _) = read_http1_resp(&mut conn).await;
        assert!(
            st.starts_with("HTTP/1.1 200"),
            "expected 200 for <=64KiB headers, got {st}"
        );
    }

    // C2：合法大小请求头但含 `#fragment` 精确返回 400 Bad Request
    {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(
            b"GET /ping#frag_only HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let (st, body) = read_http1_resp(&mut conn).await;
        assert!(
            st.starts_with("HTTP/1.1 400"),
            "expected 400 for #fragment, got {st}"
        );
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["code"], "bad_request");
    }

    // C3：> 64 KiB 超大请求头（无论是否含 `#fragment`）精确返回 431 Request Header Fields Too Large
    for target in ["/ping", "/ping#oversize_bypass"] {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        let over_val = "v".repeat(66 * 1024);
        let req_over =
            format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nX-Big: {over_val}\r\n\r\n");
        let _ = conn.write_all(req_over.as_bytes()).await;
        let mut resp_buf = Vec::new();
        conn.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 431"),
            "expected 431 for >64KiB headers on {target}, got: {resp_str}"
        );
    }

    // 场景 D：Transfer-Encoding + Content-Length 冲突（无论顺序与 CL 是否合法）均返回 400
    for raw_smuggle in [
        "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        "POST /echo#frag HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: abc\r\n\r\n0\r\n\r\n",
    ] {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        let _ = conn.write_all(raw_smuggle.as_bytes()).await;
        let (st, _) = read_http1_resp(&mut conn).await;
        assert!(
            st.starts_with("HTTP/1.1 400"),
            "expected 400 for TE+CL conflict, got {st}"
        );
    }

    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}

/// Medium-1、Medium-2 (permit & swallowed stream limit) 与 Low-1 (IPv6 Host) 综合回归测试。
#[tokio::test]
async fn allow_dedup_timeout_permit_hold_swallowed_stream_413_and_ipv6_host_validation_work() {
    let saw_permit_held_on_timeout = Arc::new(AtomicBool::new(false));
    let held_flag = Arc::clone(&saw_permit_held_on_timeout);
    let app_slot: Arc<std::sync::OnceLock<KastronApp>> = Arc::new(std::sync::OnceLock::new());
    let slot_clone = Arc::clone(&app_slot);

    struct ErrorPermitAndOverdueBypassRenderer {
        slot: Arc<std::sync::OnceLock<KastronApp>>,
        flag: Arc<AtomicBool>,
    }
    impl ErrorRenderer for ErrorPermitAndOverdueBypassRenderer {
        fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
            if ctx.status() == StatusCode::GATEWAY_TIMEOUT
                || ctx.status() == StatusCode::SERVICE_UNAVAILABLE
            {
                panic!("overdue 504 and overload 503 must bypass custom ErrorRenderer");
            }
            if ctx.status() == StatusCode::METHOD_NOT_ALLOWED {
                if let Some(app) = self.slot.get() {
                    if app.available_permits() == 0 {
                        self.flag.store(true, Ordering::SeqCst);
                    }
                }
            }
            crate::ErrorRenderer::render(&crate::DefaultJsonErrorRenderer, ctx)
        }
    }

    // 故意吞掉 `LimitedBodyStream` 超限错误并正常关闭输出流的错误业务写法
    async fn swallow_limit_stream_handler(req: RawRequest) -> KastronResult<Response> {
        let mut in_stream = req.into_limited_stream(16)?;
        let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
        tokio::spawn(async move {
            while let Some(item) =
                std::future::poll_fn(|cx| Pin::new(&mut in_stream).poll_next(cx)).await
            {
                match item {
                    Ok(chunk) => {
                        let _ = tx.send(Ok(chunk)).await;
                    }
                    Err(_swallowed_413) => {
                        break;
                    }
                }
            }
        });
        struct RxS(mpsc::Receiver<Result<Bytes, Infallible>>);
        impl Stream for RxS {
            type Item = Result<Bytes, Infallible>;
            fn poll_next(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Self::Item>> {
                self.0.poll_recv(cx)
            }
        }
        Ok(Response::new(Body::from_stream(RxS(rx))))
    }

    let app = KastronApp::builder()
        .max_concurrency(1)
        .handler_header_timeout(Duration::from_millis(40))
        .with_error_renderer(ErrorPermitAndOverdueBypassRenderer {
            slot: slot_clone,
            flag: held_flag,
        })
        .route(
            RouteSpec::get("res_get", "/resource", AccessPolicy::public()),
            dummy_ok,
        )
        .route(
            RouteSpec::head("res_head", "/resource", AccessPolicy::public()),
            dummy_ok,
        )
        .route(
            RouteSpec::get("hang", "/hang", AccessPolicy::public()),
            || async {
                std::future::pending::<()>().await;
                dummy_ok().await
            },
        )
        .route(
            RouteSpec::post("swallow", "/swallow-stream", AccessPolicy::public()),
            swallow_limit_stream_handler,
        )
        .build()
        .unwrap();
    let _ = app_slot.set(app.clone());

    // 1. Medium-1：同路径注册 GET + 显式 HEAD 时，405 的 `Allow` 头不得出现重复 `HEAD`
    let req_405 = req_builder()
        .method(Method::DELETE)
        .uri("/resource")
        .body(Body::empty())
        .unwrap();
    let (st, headers, _) = read_json_response(app.clone().oneshot(req_405).await.unwrap()).await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    let allow_val = headers.get(header::ALLOW).unwrap().to_str().unwrap();
    let head_count = allow_val.split(',').filter(|m| m.trim() == "HEAD").count();
    assert_eq!(
        head_count, 1,
        "Allow header must list HEAD exactly once, got {allow_val:?}"
    );

    // 2. Medium-2.1：Handler 超时进入 `Err(_elapsed)` 渲染 504 期间并发许可仍被持有，构造完毕后归还
    let req_hang = req_builder().uri("/hang").body(Body::empty()).unwrap();
    let (st, _, _) = read_json_response(app.clone().oneshot(req_hang).await.unwrap()).await;
    assert_eq!(st, StatusCode::GATEWAY_TIMEOUT);
    assert!(saw_permit_held_on_timeout.load(Ordering::SeqCst));
    assert_eq!(app.available_permits(), 1);

    // 3. Medium-2.3：提交后流式响应即使业务吞掉 413 试图正常结束，KastronResponseBody 仍报错中止传输
    let over_body = ChunkedSimBody::from_slices(&[b"0123456789", b"0123456789_overflow"]);
    let req_swallow = req_builder()
        .method(Method::POST)
        .uri("/swallow-stream")
        .body(over_body)
        .unwrap();
    let res = app.clone().oneshot(req_swallow).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let err = res.into_body().collect().await.unwrap_err();
    assert!(matches!(err, ResponseBodyError::RequestBodyLimitExceeded));
    assert_eq!(app.limit_exceeded_requests(), 1);

    // 4. Low-1：伪 IPv6 字面量 `Host: [:::::::]` 必须拒绝 400，合法 `[::1]:8080` 正常通过
    for bad_ipv6 in ["[:::::::]", "[1:2:3]", "[::ffff:999.1.1.1]"] {
        let req = Request::builder()
            .uri("/resource")
            .header(header::HOST, bad_ipv6)
            .body(Body::empty())
            .unwrap();
        let (st, _, _) = read_json_response(app.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_ipv6}");
    }

    let ok_ipv6 = Request::builder()
        .uri("/resource")
        .header(header::HOST, "[::1]:8080")
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = read_json_response(app.oneshot(ok_ipv6).await.unwrap()).await;
    assert_eq!(st, StatusCode::OK);
}

async fn read_http1_resp(stream: &mut TcpStream) -> (String, Vec<u8>) {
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
