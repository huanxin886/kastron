//! Kastron M0 二审收口专项集成测试：写背压超时、101 Upgrade 纳管、HEAD 元数据脱敏与分帧边界。

use std::convert::Infallible;
use std::future::Future as _;
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderValue, Request, StatusCode, header};
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tower::ServiceExt;

use crate::common::{RunningServer, find_subslice, send_raw, send_simple, wait_active_zero};
use kastron::{
    AccessPolicy, ApiOk, FallbackSpec, KastronApp, KastronError, KastronServer, RouteSpec,
    StreamCancelGuard, ValidJson, install_sanitized_panic_hook,
};

const R2_SUBPROCESS_ENV: &str = "KASTRON_R2_PANIC_SUBPROCESS";
const R2_PANIC_SIZE_HINT: &str = "SECRET_SIZE_HINT_PANIC_888";
const R2_PANIC_END_STREAM: &str = "SECRET_END_STREAM_PANIC_889";
const R2_OUTSIDE_MARKER: &str = "OUTSIDE_R2_HOST_HOOK_MARKER";

struct FlagOnDrop {
    flag: Arc<AtomicBool>,
}

impl Drop for FlagOnDrop {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::SeqCst);
    }
}

struct RxStream<T>(mpsc::Receiver<T>);

impl<T> Stream for RxStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

struct PanickingSizeHintBody;

impl HttpBody for PanickingSizeHintBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn size_hint(&self) -> SizeHint {
        panic!("{R2_PANIC_SIZE_HINT}");
    }
}

struct PanickingIsEndStreamBody {
    stage: u8,
    delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl HttpBody for PanickingIsEndStreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.stage {
            0 => {
                self.stage = 1;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk-a\n")))))
            }
            1 => {
                let sleep = self
                    .delay
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_millis(20))));
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.stage = 2;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk-b\n")))))
            }
            _ => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        if self.stage >= 2 {
            panic!("{R2_PANIC_END_STREAM}");
        }
        false
    }
}

#[tokio::test]
async fn tcp_write_backpressure_timeout_releases_permits_and_cancels_upstream() {
    let upstream_cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_flag = Arc::clone(&upstream_cancelled);

    let app = KastronApp::builder()
        .max_concurrency(1)
        .max_connections(1)
        .stream_idle_timeout(Duration::from_millis(120))
        .route(
            RouteSpec::get("bp", "/backpressure", AccessPolicy::public()),
            move || {
                let flag = Arc::clone(&cancelled_flag);
                async move {
                    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(2);
                    let upstream = tokio::spawn(async move {
                        let _drop_guard = FlagOnDrop { flag };
                        let big_chunk = Bytes::from(vec![b'x'; 256 * 1024]);
                        loop {
                            if tx.send(Ok(big_chunk.clone())).await.is_err() {
                                break;
                            }
                        }
                    });
                    let guard = StreamCancelGuard::from_join_handle(&upstream);
                    let mut res = http::Response::new(Body::from_stream(RxStream(rx)));
                    guard.attach_to_response(&mut res);
                    res
                }
            },
        )
        .build()
        .expect("build write backpressure app");
    let srv = RunningServer::spawn(app).await;

    // 收窄客户端接收窗口并停止消费响应体，制造持续写背压阻塞服务端 TCP 发送。
    let sock = TcpSocket::new_v4().unwrap();
    let _ = sock.set_recv_buffer_size(4096);
    let mut client = sock.connect(srv.addr).await.unwrap();
    client
        .write_all(b"GET /backpressure HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    client.flush().await.unwrap();

    // 仅读少量响应头字节后刻意不再读取 socket，保持连接存活等待服务端写期限触发。
    let mut head_peek = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut head_peek))
        .await
        .expect("read initial response head")
        .expect("read head bytes");
    assert!(n > 0);
    assert!(String::from_utf8_lossy(&head_peek[..n]).starts_with("HTTP/1.1 200"));

    tokio::time::timeout(Duration::from_secs(3), async {
        while !upstream_cancelled.load(Ordering::SeqCst)
            || srv.app.active_requests() != 0
            || srv.app.available_connection_permits() != 1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(
        "write backpressure timeout must abort connection, cancel upstream, and release permits",
    );

    assert_eq!(srv.app.available_permits(), 1);
    assert_eq!(srv.app.available_connection_permits(), 1);
    assert!(srv.app.cancelled_requests() >= 1);
    drop(client);
    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_101_upgrade_retains_max_connections_and_drains_on_shutdown() {
    let upgrade_started = Arc::new(Notify::new());
    let started_h = Arc::clone(&upgrade_started);

    let app = KastronApp::builder()
        .max_connections(1)
        .max_concurrency(2)
        .route(
            RouteSpec::get("ws", "/ws", AccessPolicy::public()),
            move |mut req: axum::extract::Request| {
                let started = Arc::clone(&started_h);
                async move {
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_upgrade.await {
                            started.notify_one();
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 128];
                            loop {
                                match io.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if io.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                        let _ = io.flush().await;
                                    }
                                }
                            }
                        }
                    });
                    let mut res = http::Response::new(Body::empty());
                    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    res.headers_mut()
                        .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                    res.headers_mut()
                        .insert(header::UPGRADE, HeaderValue::from_static("kastron-echo"));
                    res
                }
            },
        )
        .route(
            RouteSpec::get("ping", "/ping", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "ok": true })) },
        )
        .build()
        .expect("build 101 upgrade app");

    let app_obs = app.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        KastronServer::new(listener, app)
            .drain_timeout(Duration::from_millis(200))
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let ready_waiter = upgrade_started.notified();
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    c1.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: kastron-echo\r\n\r\n",
    )
    .await
    .unwrap();
    c1.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 256];
    while find_subslice(&resp_buf, b"\r\n\r\n").is_none() {
        let n = tokio::time::timeout(Duration::from_secs(2), c1.read(&mut tmp))
            .await
            .expect("101 response timeout")
            .expect("read 101");
        assert!(n > 0);
        resp_buf.extend_from_slice(&tmp[..n]);
    }
    assert!(String::from_utf8_lossy(&resp_buf).starts_with("HTTP/1.1 101 Switching Protocols"));
    tokio::time::timeout(Duration::from_secs(2), ready_waiter)
        .await
        .expect("upgrade task must become ready");

    // 101 Upgrade 移交后仍必须占用唯一连接许可，新连接必须快速返回 503 + Retry-After
    c1.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    c1.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
    assert_eq!(app_obs.available_connection_permits(), 0);
    assert_eq!(app_obs.active_connections(), 1);

    let c2_resp = send_simple(addr, "GET", "/ping").await;
    assert_eq!(c2_resp.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(c2_resp.headers.get(header::RETRY_AFTER).unwrap(), "1");

    // 停机时必须中断活跃升级流并回收连接许可
    let _ = shutdown_tx.send(());
    let srv_res = tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .expect("server must drain upgraded connection within timeout")
        .expect("server join");
    assert!(srv_res.is_ok());

    let mut close_probe = [0u8; 32];
    match tokio::time::timeout(Duration::from_millis(500), c1.read(&mut close_probe)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("upgraded client socket must close on shutdown, got {other:?}"),
    }
    drop(c1);
    assert_eq!(app_obs.available_connection_permits(), 1);
}

#[tokio::test]
async fn tcp_subprocess_head_size_hint_and_is_end_stream_panic_zero_stderr_leak() {
    if std::env::var_os(R2_SUBPROCESS_ENV).is_none() {
        let exe = std::env::current_exe().expect("test exe path");
        let output = Command::new(exe)
            .env(R2_SUBPROCESS_ENV, "1")
            .arg("--exact")
            .arg("m0::rereview::tcp_subprocess_head_size_hint_and_is_end_stream_panic_zero_stderr_leak")
            .arg("--nocapture")
            .output()
            .expect("spawn r2 panic subprocess");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child exited with {}: stdout={stdout}\nstderr={stderr}",
            output.status
        );
        assert!(
            !stderr.contains(R2_PANIC_SIZE_HINT) && !stdout.contains(R2_PANIC_SIZE_HINT),
            "size_hint panic sentinel leaked!\nstderr={stderr}"
        );
        assert!(
            !stderr.contains(R2_PANIC_END_STREAM) && !stdout.contains(R2_PANIC_END_STREAM),
            "is_end_stream panic sentinel leaked!\nstderr={stderr}"
        );
        assert!(stderr.contains("kastron: panic intercepted and sanitized"));
        assert!(stderr.contains(R2_OUTSIDE_MARKER));
        return;
    }

    install_sanitized_panic_hook();

    let app = KastronApp::builder()
        .fallback(
            FallbackSpec::new("fb_panic_sh", AccessPolicy::public()),
            || async { http::Response::new(Body::new(PanickingSizeHintBody)) },
        )
        .route(
            RouteSpec::get("end_panic", "/panic-end-stream", AccessPolicy::public()),
            || async {
                http::Response::new(Body::new(PanickingIsEndStreamBody {
                    stage: 0,
                    delay: None,
                }))
            },
        )
        .build()
        .expect("build r2 panic app");
    let srv = RunningServer::spawn(app).await;

    // 1. 自定义 fallback 的 HEAD size_hint() panic -> 脱敏 500（空体）且无任何哨兵泄露
    let r_head_500 = send_simple(srv.addr, "HEAD", "/any-fallback-path").await;
    assert_eq!(r_head_500.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(r_head_500.body.is_empty());

    // 2. 响应体首帧之后 is_end_stream() panic -> 中止流（不输出 0\r\n\r\n），记录 cancelled
    let mut conn = TcpStream::connect(srv.addr).await.unwrap();
    conn.write_all(b"GET /panic-end-stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match conn.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&tmp[..n]),
            }
        }
    })
    .await
    .expect("is_end_stream panic must abort stream");
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "got: {text:?}");
    assert!(text.contains("chunk-a"), "got: {text:?}");
    assert!(!text.ends_with("0\r\n\r\n"));
    assert!(!text.contains(R2_PANIC_END_STREAM));
    drop(conn);
    wait_active_zero(&srv.app).await;
    assert!(srv.app.cancelled_requests() >= 1);

    srv.shutdown().await;

    let outside = std::panic::catch_unwind(|| {
        panic!("{R2_OUTSIDE_MARKER}");
    });
    assert!(outside.is_err());
}

#[tokio::test]
async fn tcp_connect_te_cl_long_chunk_line_streaming_head_raw_401_and_rfc6838_mime() {
    let app = KastronApp::builder()
        .max_body_bytes(64)
        .route(
            RouteSpec::get("stream_head", "/stream-unknown", AccessPolicy::public()),
            || async {
                let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
                tokio::spawn(async move {
                    let _ = tx.send(Ok(Bytes::from_static(b"hello"))).await;
                    let _ = tx.send(Ok(Bytes::from_static(b"world"))).await;
                });
                http::Response::new(Body::from_stream(RxStream(rx)))
            },
        )
        .route(
            RouteSpec::get("fixed_head", "/fixed-json", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "ok": true })) },
        )
        .route(
            RouteSpec::get("raw_401", "/raw-401", AccessPolicy::public()),
            || async { (StatusCode::UNAUTHORIZED, "raw unauthorized") },
        )
        .route(
            RouteSpec::post("json_check", "/json-check", AccessPolicy::public()),
            |ValidJson(val): ValidJson<Value>| async move { ApiOk::new(val) },
        )
        .route(
            RouteSpec::post("native_body", "/native-fixed", AccessPolicy::public()),
            |body: Body| async move {
                let bytes = axum::body::to_bytes(body, 1024 * 1024)
                    .await
                    .map_err(|_| KastronError::bad_request("malformed or invalid request body"))?;
                Ok::<_, KastronError>(ApiOk::new(json!({ "native_len": bytes.len() })))
            },
        )
        .build()
        .expect("build r2 protocol invariants app");

    // 1. Tower 层验证：known-size Body 超限时 HardLimitedRequestBody::size_hint 不 panic，且返结构化 413
    let tower_over_req = Request::builder()
        .method("POST")
        .uri("/native-fixed")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_LENGTH, "4")
        .body(Body::from(vec![b'z'; 80]))
        .unwrap();
    let tower_over_res = app.clone().oneshot(tower_over_req).await.unwrap();
    assert_eq!(tower_over_res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let tower_over_bytes = axum::body::to_bytes(Body::new(tower_over_res.into_body()), 8192)
        .await
        .unwrap();
    let tower_over_json: Value = serde_json::from_slice(&tower_over_bytes).unwrap();
    assert_eq!(tower_over_json["error"]["code"], "payload_too_large");

    let srv = RunningServer::spawn(app).await;

    // 2. CONNECT + TE + CL 必须走 Wire 检验并返回 400
    let connect_te_cl = send_raw(
        srv.addr,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nConnection: close\r\n\r\n0\r\n\r\n",
        false,
    )
    .await;
    assert_eq!(connect_te_cl.status, StatusCode::BAD_REQUEST);
    assert_eq!(connect_te_cl.json()["error"]["code"], "bad_request");

    // 3. 长 chunk-size 行无论一次写入还是分片写入，均须一致终止当前连接，绝不透传污染后续 Keep-Alive
    let long_ext = "a".repeat(17 * 1024);
    let long_chunk_req = format!(
        "POST /native-fixed HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5;{long_ext}\r\nhello\r\n0\r\n\r\nGET /fixed-json HTTP/1.1\r\nHost: localhost\r\n\r\n"
    );
    let mut outcomes = Vec::new();
    for split_write in [false, true] {
        let mut conn = TcpStream::connect(srv.addr).await.unwrap();
        let bytes = long_chunk_req.as_bytes();
        if split_write {
            conn.write_all(&bytes[..4096]).await.unwrap();
            conn.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = conn.write_all(&bytes[4096..]).await;
        } else {
            let _ = conn.write_all(bytes).await;
        }
        let mut out = Vec::new();
        let mut tmp = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match conn.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&tmp[..n]),
                }
            }
        })
        .await
        .expect("oversized chunk-size line must terminate connection");
        let txt = String::from_utf8_lossy(&out).into_owned();
        // 只匹配完整 HTTP 状态行前缀而非裸数字 "431"，避免随机 `x-request-id` 等响应头偶发包含 "431" 引发抖动，
        // 同时保留全串匹配以捕捉紧跟在前序无换行响应体之后的透传响应。
        assert!(
            !txt.contains("HTTP/1.1 431")
                && !txt.contains("HTTP/1.0 431")
                && !txt.contains("HTTP/1.1 200")
                && !txt.contains("HTTP/1.0 200"),
            "oversized chunk-size line (split={split_write}) must never pass through to next request: {txt:?}"
        );
        let status_prefix = txt.lines().next().unwrap_or("").to_owned();
        outcomes.push(status_prefix);
        drop(conn);
        wait_active_zero(&srv.app).await;
    }
    assert_eq!(
        outcomes[0], outcomes[1],
        "split and unsplit oversized chunk-size lines must behave consistently: {outcomes:?}"
    );

    // 4. 未知长度流式 HEAD 不得误补 Content-Length: 0；定长 HEAD 仍保留准确 Content-Length
    let r_stream_head = send_simple(srv.addr, "HEAD", "/stream-unknown").await;
    assert_eq!(r_stream_head.status, StatusCode::OK);
    assert!(r_stream_head.body.is_empty());
    assert!(
        !r_stream_head.headers.contains_key(header::CONTENT_LENGTH),
        "unknown-length streaming HEAD must omit Content-Length instead of emitting 0"
    );

    let r_fixed_head = send_simple(srv.addr, "HEAD", "/fixed-json").await;
    assert_eq!(r_fixed_head.status, StatusCode::OK);
    assert!(r_fixed_head.body.is_empty());
    assert_eq!(
        r_fixed_head.headers.get(header::CONTENT_LENGTH).unwrap(),
        "11"
    );

    // 5. 直接返回无元数据 401 统一出口自动补合法 WWW-Authenticate
    let r_raw_401 = send_simple(srv.addr, "GET", "/raw-401").await;
    assert_eq!(r_raw_401.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        r_raw_401.headers.get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );

    // 6. RFC 6838 §4.2 拒绝 application/*+json 通配符
    let wildcard_mime = send_raw(
        srv.addr,
        b"POST /json-check HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/*+json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        false,
    )
    .await;
    assert_eq!(wildcard_mime.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    srv.shutdown().await;
}
