//! Kastron M0 安全加固专项集成测试（独立子进程 stderr 脱敏、Host/Fragment、Builder 预检、Body 夹紧与有界准入）。

use std::convert::Infallible;
use std::future::Future as _;
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::{StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::common::{
    RunningServer, read_http_response, read_keepalive_http_response, send_raw, wait_active_zero,
};
use kastron::{
    AccessPolicy, ApiOk, BuildError, DefaultJsonErrorRenderer, ErrorRenderContext, ErrorRenderer,
    FallbackSpec, KastronApp, KastronError, KastronResult, MAX_ROUTE_PARAMS, MAX_TIMEOUT_DURATION,
    RenderedError, RouteGroup, RouteSpec, StaticTokenVerifier, install_sanitized_panic_hook,
};

const PANIC_SUBPROCESS_ENV: &str = "KASTRON_TCP_PANIC_SUBPROCESS";
const PANIC_SENTINEL: &str = "SECRET_LEAK_TOKEN_999";
const PANIC_DROP_SENTINEL: &str = "SECRET_LEAK_TOKEN_999_DROP_NESTED";
const OUTSIDE_HOOK_MARKER: &str = "OUTSIDE_KASTRON_SCOPE_HOST_HOOK_OK";

struct NestedPanicPayload;

impl Drop for NestedPanicPayload {
    fn drop(&mut self) {
        panic!("{PANIC_DROP_SENTINEL}");
    }
}

struct MidStreamPanicBody {
    stage: u8,
    delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl HttpBody for MidStreamPanicBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.stage {
            0 => {
                self.stage = 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(
                    b"stream-prefix\n",
                )))))
            }
            1 => {
                let sleep = self
                    .delay
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(20))));
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.stage = 2;
                panic!("{PANIC_SENTINEL}");
            }
            _ => Poll::Ready(None),
        }
    }
}

#[tokio::test]
async fn tcp_subprocess_panic_hook_zero_stderr_and_response_leak() {
    if std::env::var_os(PANIC_SUBPROCESS_ENV).is_none() {
        let exe = std::env::current_exe().expect("integration test exe path");
        let output = Command::new(exe)
            .env(PANIC_SUBPROCESS_ENV, "1")
            .arg("--exact")
            .arg("m0::transport_hardening::tcp_subprocess_panic_hook_zero_stderr_and_response_leak")
            .arg("--nocapture")
            .output()
            .expect("spawn subprocess for stderr capture");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child test process failed: status={} stdout={stdout}\nstderr={stderr}",
            output.status
        );
        assert!(
            !stderr.contains(PANIC_SENTINEL) && !stdout.contains(PANIC_SENTINEL),
            "panic sentinel leaked to process output!\nstdout={stdout}\nstderr={stderr}"
        );
        assert!(
            !stderr.contains(PANIC_DROP_SENTINEL) && !stdout.contains(PANIC_DROP_SENTINEL),
            "nested drop panic sentinel leaked to process output!\nstderr={stderr}"
        );
        assert!(
            stderr.contains("kastron: panic intercepted and sanitized"),
            "expected sanitized intercept log in stderr: {stderr}"
        );
        assert!(
            stderr.contains(OUTSIDE_HOOK_MARKER),
            "expected outside-scope panic to pass through to host hook: {stderr}"
        );
        return;
    }

    install_sanitized_panic_hook();

    struct PanickingRenderer;

    impl ErrorRenderer for PanickingRenderer {
        fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
            if ctx.code() == "panic_renderer" {
                panic!("{PANIC_SENTINEL}");
            }
            if ctx.code() == "custom_new" {
                return RenderedError::new(
                    header::HeaderValue::from_static("application/json"),
                    Bytes::from_static(br#"{"error":{"code":"custom_new"}}"#),
                );
            }
            DefaultJsonErrorRenderer.render(ctx)
        }
    }

    async fn panic_handler() -> ApiOk<Value> {
        panic!("{PANIC_SENTINEL}");
    }

    async fn panic_drop_handler() -> ApiOk<Value> {
        std::panic::panic_any(NestedPanicPayload);
    }

    async fn panic_renderer_handler() -> KastronResult<ApiOk<Value>> {
        Err(KastronError::bad_request("trigger").with_code("panic_renderer"))
    }

    async fn panic_body_handler() -> http::Response<Body> {
        http::Response::new(Body::new(MidStreamPanicBody {
            stage: 0,
            delay: None,
        }))
    }

    let app = KastronApp::builder()
        .with_error_renderer(PanickingRenderer)
        .route(
            RouteSpec::get("ph", "/panic-handler", AccessPolicy::public()),
            panic_handler,
        )
        .route(
            RouteSpec::get("pd", "/panic-drop", AccessPolicy::public()),
            panic_drop_handler,
        )
        .route(
            RouteSpec::get("pr", "/panic-renderer", AccessPolicy::public()),
            panic_renderer_handler,
        )
        .route(
            RouteSpec::get("pb", "/panic-body", AccessPolicy::public()),
            panic_body_handler,
        )
        .build()
        .expect("build panic subprocess app");
    let srv = RunningServer::spawn(app).await;

    for path in ["/panic-handler", "/panic-drop", "/panic-renderer"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let resp = send_raw(srv.addr, req.as_bytes(), false).await;
        assert_eq!(resp.status, StatusCode::INTERNAL_SERVER_ERROR);
        let text = resp.text();
        assert!(!text.contains(PANIC_SENTINEL));
        assert!(!text.contains(PANIC_DROP_SENTINEL));
        assert_eq!(resp.json()["error"]["code"], "internal_error");
    }

    // 响应体轮询 panic：已提交 200 后须立即中止连接，不泄露哨兵且记录 cancelled
    let mut stream_conn = TcpStream::connect(srv.addr).await.unwrap();
    stream_conn
        .write_all(b"GET /panic-body HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut raw_stream = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut tmp = [0u8; 512];
        loop {
            match stream_conn.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw_stream.extend_from_slice(&tmp[..n]),
            }
        }
    })
    .await
    .expect("panicking response body must abort connection");
    let stream_text = String::from_utf8_lossy(&raw_stream);
    assert!(
        stream_text.starts_with("HTTP/1.1 200 OK"),
        "expected flushed 200 headers before mid-stream panic abort, got: {stream_text:?}"
    );
    assert!(
        stream_text.contains("stream-prefix"),
        "expected first chunk before mid-stream panic abort, got: {stream_text:?}"
    );
    assert!(!stream_text.contains(PANIC_SENTINEL));
    assert!(!stream_text.ends_with("0\r\n\r\n"));
    drop(stream_conn);
    wait_active_zero(&srv.app).await;
    assert!(srv.app.cancelled_requests() >= 1);

    srv.shutdown().await;

    // 作用域外 panic 仍须透传宿主既有 hook
    let outside = std::panic::catch_unwind(|| {
        panic!("{OUTSIDE_HOOK_MARKER}");
    });
    assert!(outside.is_err());
}

#[tokio::test]
async fn tcp_fragment_and_host_authority_validation() {
    let business_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_route = Arc::clone(&business_hits);

    let app = KastronApp::builder()
        .max_connections(4)
        .route(
            RouteSpec::get("echo", "/api/v1/echo", AccessPolicy::public()),
            move |headers: http::HeaderMap| {
                let hits = Arc::clone(&hits_for_route);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let host = headers
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    ApiOk::new(json!({ "host": host }))
                }
            },
        )
        .build()
        .expect("build host & fragment validation app");
    let srv = RunningServer::spawn(app).await;

    // 1. 含 `#fragment` 的请求目标必须在进入业务前被 400 拒绝
    let fragment_reqs = [
        b"GET /api/v1/echo#frag HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice(),
        b"GET /api/v1/echo?x=1#frag HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice(),
        b"GET http://localhost/api/v1/echo#frag HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".as_slice(),
    ];
    for raw in fragment_reqs {
        let resp = send_raw(srv.addr, raw, false).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["error"]["code"], "bad_request");
    }

    // 2. Host 缺失、重复、非法以及与 absolute-form authority 冲突均返回 400
    let bad_host_reqs: &[&[u8]] = &[
        b"GET /api/v1/echo HTTP/1.1\r\nConnection: close\r\n\r\n",
        b"GET /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        b"GET /api/v1/echo HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n",
        b"GET /api/v1/echo HTTP/1.1\r\nHost: admin@localhost\r\nConnection: close\r\n\r\n",
        b"GET /api/v1/echo HTTP/1.1\r\nHost: localhost:99999\r\nConnection: close\r\n\r\n",
        b"GET /api/v1/echo HTTP/1.1\r\nHost: [::1\r\nConnection: close\r\n\r\n",
        b"GET /api/v1/echo HTTP/1.1\r\nHost: [:::::::]\r\nConnection: close\r\n\r\n",
        b"GET http://api.example.com/api/v1/echo HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n",
        b"POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
        b"POST /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: abc\r\nConnection: close\r\n\r\n0\r\n\r\n",
    ];
    for raw in bad_host_reqs {
        let mut conn = TcpStream::connect(srv.addr).await.unwrap();
        conn.write_all(raw).await.unwrap();
        conn.flush().await.unwrap();
        let resp =
            tokio::time::timeout(Duration::from_secs(2), read_http_response(&mut conn, false))
                .await
                .expect("bad Host must respond quickly")
                .expect("read bad Host response");
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "expected 400 for {:?}",
            String::from_utf8_lossy(raw)
        );
    }

    assert_eq!(
        business_hits.load(Ordering::SeqCst),
        0,
        "rejected fragment/Host requests must never enter business handler"
    );

    // 3. 大小写等价的 absolute-form 与 Host 合并为小写规范 Host
    let ok_abs = send_raw(
        srv.addr,
        b"GET http://API.Example.COM:8080/api/v1/echo HTTP/1.1\r\nHost: api.example.com:8080\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    assert_eq!(ok_abs.status, StatusCode::OK);
    assert_eq!(ok_abs.json()["host"], "api.example.com:8080");
    assert_eq!(business_hits.load(Ordering::SeqCst), 1);

    // 4. 64 KiB 请求头边界两侧（不含 #fragment）独立断言：<=64 KiB 正常 200；>64 KiB 返 431、关闭连接且归还许可
    let ok_head_val = "h".repeat(56 * 1024);
    let ok_head_req = format!(
        "GET /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nX-Large-Header: {ok_head_val}\r\nConnection: close\r\n\r\n"
    );
    let r_under_64k = send_raw(srv.addr, ok_head_req.as_bytes(), false).await;
    assert_eq!(r_under_64k.status, StatusCode::OK);
    assert_eq!(business_hits.load(Ordering::SeqCst), 2);

    let over_head_val = "h".repeat(66 * 1024);
    let over_head_req = format!(
        "GET /api/v1/echo HTTP/1.1\r\nHost: localhost\r\nX-Too-Large: {over_head_val}\r\n\r\n"
    );
    let conn_over = TcpStream::connect(srv.addr).await.unwrap();
    let (mut rd_over, mut wr_over) = conn_over.into_split();
    let over_bytes = over_head_req.into_bytes();
    let writer = tokio::spawn(async move {
        let _ = wr_over.write_all(&over_bytes).await;
        let _ = wr_over.flush().await;
    });
    let mut raw_431 = Vec::new();
    let mut tmp_431 = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rd_over.read(&mut tmp_431).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw_431.extend_from_slice(&tmp_431[..n]),
            }
        }
    })
    .await
    .expect("oversized header (>64 KiB) must return 431 and close connection");
    writer.abort();
    let text_431 = String::from_utf8_lossy(&raw_431);
    assert!(
        text_431.starts_with("HTTP/1.1 431"),
        "expected 431 for >64 KiB header without fragment, got: {text_431:?}"
    );
    assert_eq!(
        business_hits.load(Ordering::SeqCst),
        2,
        "oversized header (>64 KiB) must never enter business handler"
    );
    drop(rd_over);
    wait_active_zero(&srv.app).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while srv.app.available_connection_permits() != 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("connection permits must be restored after 431 close");

    srv.shutdown().await;
}

#[tokio::test]
async fn builder_preflight_returns_build_error_without_panicking() {
    async fn ok_handler() -> ApiOk<Value> {
        ApiOk::new(json!({ "ok": true }))
    }

    // 1. 26 个路径参数返 Err(BuildError)，25 个参数允许通过
    let path_26 = (1..=26)
        .map(|i| format!("{{p{i}}}"))
        .collect::<Vec<_>>()
        .join("/");
    let path_25 = (1..=MAX_ROUTE_PARAMS)
        .map(|i| format!("{{p{i}}}"))
        .collect::<Vec<_>>()
        .join("/");

    let res_26 = KastronApp::builder()
        .route(
            RouteSpec::get("p26", format!("/{path_26}"), AccessPolicy::public()),
            ok_handler,
        )
        .build();
    assert!(matches!(res_26, Err(BuildError::InvalidRoutePath { .. })));

    let res_25 = KastronApp::builder()
        .route(
            RouteSpec::get("p25", format!("/{path_25}"), AccessPolicy::public()),
            ok_handler,
        )
        .build();
    assert!(res_25.is_ok());

    // 2. 超大 max_concurrency / max_connections / max_wait_queue 与超大超时均返 Err(BuildError::InvalidConfig)
    for bad_builder in [
        KastronApp::builder().max_concurrency(usize::MAX),
        KastronApp::builder().max_connections(usize::MAX),
        KastronApp::builder().max_wait_queue(usize::MAX),
        KastronApp::builder().header_read_timeout(Duration::MAX),
        KastronApp::builder().body_read_timeout(MAX_TIMEOUT_DURATION + Duration::from_secs(1)),
        KastronApp::builder().handler_header_timeout(Duration::MAX),
        KastronApp::builder().stream_idle_timeout(Duration::MAX),
    ] {
        assert!(matches!(
            bad_builder.build(),
            Err(BuildError::InvalidConfig { .. })
        ));
    }

    // 3. 同名 auth_verifier 返 Err(BuildError::DuplicateAuthVerifier)
    let v1 = StaticTokenVerifier::bearer("bearer").with_token("tok1", "u1");
    let v2 = StaticTokenVerifier::bearer("bearer").with_token("tok2", "u2");
    let debug_str = format!("{v1:?}");
    assert!(
        !debug_str.contains("tok1") && debug_str.contains("<redacted>"),
        "StaticTokenVerifier Debug leaked token: {debug_str}"
    );
    let dup_auth = KastronApp::builder()
        .auth_verifier("bearer", v1)
        .auth_verifier("bearer", v2)
        .build();
    assert!(matches!(
        dup_auth,
        Err(BuildError::DuplicateAuthVerifier { ref scheme }) if scheme == "bearer"
    ));

    // 4. 字面段含 %2F 与保留捕获名 __private__axum* 均返 Err(BuildError::InvalidRoutePath)
    let encoded_slash = KastronApp::builder()
        .route(
            RouteSpec::get("enc", "/files%2Fraw", AccessPolicy::public()),
            ok_handler,
        )
        .build();
    assert!(matches!(
        encoded_slash,
        Err(BuildError::InvalidRoutePath { .. })
    ));

    let reserved_param = KastronApp::builder()
        .route(
            RouteSpec::get(
                "priv",
                "/items/{__private__axum_secret}",
                AccessPolicy::public(),
            ),
            ok_handler,
        )
        .build();
    assert!(matches!(
        reserved_param,
        Err(BuildError::InvalidRoutePath { .. })
    ));

    // 5. RouteGroup 根子路由 `/` 保留声明的尾斜杠
    let v1_group = RouteGroup::new("/v1").route(
        RouteSpec::get("v1_root", "/", AccessPolicy::public()),
        ok_handler,
    );
    let grp_app = KastronApp::builder().group(v1_group).build().unwrap();
    assert_eq!(grp_app.routes()[0].path, "/v1/");
}

#[tokio::test]
async fn tcp_route_override_clamped_and_native_body_extractor_returns_413() {
    async fn native_body_handler(body: Body) -> ApiOk<Value> {
        let len = match axum::body::to_bytes(body, 1024 * 1024).await {
            Ok(b) => b.len(),
            Err(_) => 0,
        };
        ApiOk::new(json!({ "len": len }))
    }

    let app = KastronApp::builder()
        .max_body_bytes(64)
        .route(
            RouteSpec::post("native_over", "/native", AccessPolicy::public()).max_body_bytes(4096),
            native_body_handler,
        )
        .fallback(
            FallbackSpec::new("fb_over", AccessPolicy::public()).max_body_bytes(4096),
            native_body_handler,
        )
        .build()
        .expect("build clamp & native body app");
    assert_eq!(app.routes()[0].effective_max_body_bytes, 64);

    let srv = RunningServer::spawn(app).await;

    // 1. 路由覆盖 > 全局上限仍夹紧至 64 字节，原生 Body 提取器定长超限返结构化 413
    let mut fixed_over =
        b"POST /native HTTP/1.1\r\nHost: localhost\r\nContent-Length: 80\r\nConnection: close\r\n\r\n"
            .to_vec();
    fixed_over.extend_from_slice(&[b'x'; 80]);
    let r_fixed = send_raw(srv.addr, &fixed_over, false).await;
    assert_eq!(r_fixed.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r_fixed.json()["error"]["code"], "payload_too_large");

    // 2. 原生 Body 提取器分块未知长度超限（>64）同样强制映射为结构化 413
    let chunked_over = concat!(
        "POST /native HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        "28\r\n0123456789012345678901234567890123456789\r\n",
        "28\r\n0123456789012345678901234567890123456789\r\n",
        "0\r\n\r\n"
    );
    let r_chunked = send_raw(srv.addr, chunked_over.as_bytes(), false).await;
    assert_eq!(r_chunked.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r_chunked.json()["error"]["code"], "payload_too_large");

    // 3. Fallback 覆盖 > 全局上限同样被夹紧为 64
    let r_fb = send_raw(
        srv.addr,
        chunked_over.replace("/native", "/fb-any").as_bytes(),
        false,
    )
    .await;
    assert_eq!(r_fb.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r_fb.json()["error"]["code"], "payload_too_large");
    assert!(srv.app.limit_exceeded_requests() >= 3);
    wait_active_zero(&srv.app).await;

    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_bounded_max_connections_and_max_wait_queue_fast_503_retry_after() {
    let hold_entered = Arc::new(Notify::new());
    let hold_release = Arc::new(Notify::new());
    let entered_h = Arc::clone(&hold_entered);
    let release_h = Arc::clone(&hold_release);

    let app = KastronApp::builder()
        .max_connections(2)
        .max_concurrency(1)
        .max_wait_queue(1)
        .handler_header_timeout(Duration::from_secs(5))
        .route(
            RouteSpec::get("hold", "/hold", AccessPolicy::public()),
            move || {
                let entered = Arc::clone(&entered_h);
                let release = Arc::clone(&release_h);
                async move {
                    entered.notify_waiters();
                    release.notified().await;
                    ApiOk::new(json!({ "released": true }))
                }
            },
        )
        .route(
            RouteSpec::get("fast", "/fast", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "fast": true })) },
        )
        .build()
        .expect("build bounded admission app");
    let srv = RunningServer::spawn(app).await;

    // 连接 1：占用唯一执行许可（max_concurrency=1）
    let mut c1 = TcpStream::connect(srv.addr).await.unwrap();
    c1.write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    hold_entered.notified().await;
    assert_eq!(srv.app.active_requests(), 1);

    // 连接 2：进入唯一等待槽位（max_wait_queue=1，同时占用第 2 个连接许可）
    let mut c2 = TcpStream::connect(srv.addr).await.unwrap();
    c2.write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 连接 3：超过 max_connections=2，立即快速返回 503 + Retry-After: 1
    let r_conn_full = tokio::time::timeout(
        Duration::from_millis(500),
        send_raw(
            srv.addr,
            b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            false,
        ),
    )
    .await;
    let resp_conn_full = r_conn_full.expect("max_connections full must fast-reject");
    assert_eq!(resp_conn_full.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        resp_conn_full.headers.get(header::RETRY_AFTER).unwrap(),
        "1"
    );
    assert_eq!(
        resp_conn_full.json()["error"]["code"],
        "service_unavailable"
    );

    // 释放连接 1 后，连接 1 与排队中的连接 2 均须正常成功完成
    hold_release.notify_waiters();
    let mut carry1 = Vec::new();
    let r1 = read_keepalive_http_response(&mut c1, &mut carry1, false)
        .await
        .unwrap();
    assert_eq!(r1.status, StatusCode::OK);
    let mut carry2 = Vec::new();
    let r2 = read_keepalive_http_response(&mut c2, &mut carry2, false)
        .await
        .unwrap();
    assert_eq!(r2.status, StatusCode::OK);
    drop(c1);
    drop(c2);
    wait_active_zero(&srv.app).await;
    srv.shutdown().await;

    // 单独验证 max_wait_queue=1 满载且连接充足时的快速 503 + Retry-After
    let hold_entered_q = Arc::new(Notify::new());
    let hold_release_q = Arc::new(Notify::new());
    let eq = Arc::clone(&hold_entered_q);
    let rq = Arc::clone(&hold_release_q);
    let queue_app = KastronApp::builder()
        .max_connections(8)
        .max_concurrency(1)
        .max_wait_queue(1)
        .handler_header_timeout(Duration::from_secs(5))
        .route(
            RouteSpec::get("hold", "/hold", AccessPolicy::public()),
            move || {
                let e = Arc::clone(&eq);
                let r = Arc::clone(&rq);
                async move {
                    e.notify_waiters();
                    r.notified().await;
                    ApiOk::new(json!({ "ok": true }))
                }
            },
        )
        .route(
            RouteSpec::get("fast", "/fast", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "ok": true })) },
        )
        .build()
        .unwrap();
    let q_srv = RunningServer::spawn(queue_app).await;

    let mut q1 = TcpStream::connect(q_srv.addr).await.unwrap();
    q1.write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    hold_entered_q.notified().await;

    let mut q2 = TcpStream::connect(q_srv.addr).await.unwrap();
    q2.write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 第 3 个并发请求：连接许可充足，但 wait_queue=1 已满，须立即返回 503 + Retry-After: 1
    let q3_resp = send_raw(
        q_srv.addr,
        b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        false,
    )
    .await;
    assert_eq!(q3_resp.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(q3_resp.headers.get(header::RETRY_AFTER).unwrap(), "1");
    assert_eq!(q3_resp.json()["error"]["code"], "service_unavailable");

    hold_release_q.notify_waiters();
    let mut c1_buf = Vec::new();
    let mut c2_buf = Vec::new();
    assert_eq!(
        read_keepalive_http_response(&mut q1, &mut c1_buf, false)
            .await
            .unwrap()
            .status,
        StatusCode::OK
    );
    assert_eq!(
        read_keepalive_http_response(&mut q2, &mut c2_buf, false)
            .await
            .unwrap()
            .status,
        StatusCode::OK
    );
    drop(q1);
    drop(q2);
    wait_active_zero(&q_srv.app).await;
    q_srv.shutdown().await;
}
