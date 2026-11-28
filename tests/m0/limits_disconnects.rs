//! Kastron M0 真实 TCP 集成测试：Body 硬上限、Content-Length 不一致分帧、三层超时与断连取消。

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use futures_core::Stream;
use http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio::time::MissedTickBehavior;
use tower::ServiceExt;

use crate::common::{
    RunningServer, TickStreamBody, find_subslice, read_http_response, read_keepalive_http_response,
    send_raw, send_simple, wait_active_zero,
};
use kastron::{
    AccessPolicy, ApiOk, KastronApp, KastronResult, RawRequest, RouteSpec, StreamCancelGuard,
};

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

#[tokio::test]
async fn tcp_body_hard_limits_live_abort_and_content_length_mismatch() {
    async fn raw_widen(req: RawRequest) -> KastronResult<ApiOk<Value>> {
        let bytes = req.into_limited_bytes(10 * 1024 * 1024).await?;
        Ok(ApiOk::new(json!({
            "len": bytes.len(),
            "text": String::from_utf8_lossy(&bytes),
        })))
    }

    async fn raw_stream(req: RawRequest) -> KastronResult<http::Response<Body>> {
        let stream = req.into_limited_stream(48)?;
        Ok(http::Response::new(Body::new(stream)))
    }

    async fn raw_stream_tight(req: RawRequest) -> KastronResult<http::Response<Body>> {
        let stream = req.into_limited_stream(16)?;
        Ok(http::Response::new(Body::new(stream)))
    }

    let app = KastronApp::builder()
        .max_body_bytes(64)
        .max_concurrency(4)
        .route(
            RouteSpec::post("widen", "/widen", AccessPolicy::public()),
            raw_widen,
        )
        .route(
            RouteSpec::post("stream", "/stream", AccessPolicy::public()),
            raw_stream,
        )
        .route(
            RouteSpec::post("stream_tight", "/stream-tight", AccessPolicy::public()),
            raw_stream_tight,
        )
        .build()
        .expect("build body limit app");
    let srv = RunningServer::spawn(app).await;

    // 1. 定长超限 413
    let mut fixed_req =
        b"POST /widen HTTP/1.1\r\nHost: localhost\r\nContent-Length: 80\r\nConnection: close\r\n\r\n"
            .to_vec();
    fixed_req.extend_from_slice(&[b'a'; 80]);
    let r_fixed = send_raw(srv.addr, &fixed_req, false).await;
    assert_eq!(r_fixed.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(srv.app.limit_exceeded_requests() >= 1);
    wait_active_zero(&srv.app).await;

    // 2. 流式出口定长收紧超限在提交前直接返 413（绝不发出 200 OK）
    let mut tight_req =
        b"POST /stream-tight HTTP/1.1\r\nHost: localhost\r\nContent-Length: 32\r\nConnection: close\r\n\r\n"
            .to_vec();
    tight_req.extend_from_slice(&[b'b'; 32]);
    let r_tight = send_raw(srv.addr, &tight_req, false).await;
    assert_eq!(r_tight.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(r_tight.json()["error"]["code"], "payload_too_large");

    // 3. chunked 未知长度提交前超限 -> 413
    let chunked_over = concat!(
        "POST /widen HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        "28\r\n0123456789012345678901234567890123456789\r\n",
        "28\r\n0123456789012345678901234567890123456789\r\n",
        "0\r\n\r\n"
    );
    let r_chunked = send_raw(srv.addr, chunked_over.as_bytes(), false).await;
    assert_eq!(r_chunked.status, StatusCode::PAYLOAD_TOO_LARGE);

    // 4. 提交后流超限：客户端保持连接存活，断言服务端主动中止传输且 active_requests() 归零、limit_exceeded >= 1
    let before_limit_count = srv.app.limit_exceeded_requests();
    let stream_over = concat!(
        "POST /stream HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
        "20\r\n0123456789abcdef0123456789abcdef\r\n",
        "20\r\n0123456789abcdef0123456789abcdef\r\n",
        "0\r\n\r\n"
    );
    let mut tcp = TcpStream::connect(srv.addr).await.unwrap();
    tcp.write_all(stream_over.as_bytes()).await.unwrap();
    tcp.flush().await.unwrap();

    let mut stream_bytes = Vec::new();
    let mut tmp = [0u8; 512];
    let read_outcome = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match tcp.read(&mut tmp).await {
                Ok(0) => break Ok::<_, std::io::Error>(()),
                Ok(n) => stream_bytes.extend_from_slice(&tmp[..n]),
                Err(err) => break Err(err),
            }
        }
    })
    .await
    .expect("server must actively terminate over-limit stream while client remains connected");
    if let Err(err) = read_outcome {
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            ),
            "unexpected socket error on aborted stream: {err:?}"
        );
    }
    let stream_text = String::from_utf8_lossy(&stream_bytes);
    assert!(stream_text.starts_with("HTTP/1.1 200 OK"));
    assert!(!stream_text.ends_with("0\r\n\r\n"));
    // 故意在 drop(tcp) 之前检查许可与计数
    wait_active_zero(&srv.app).await;
    assert!(
        srv.app.limit_exceeded_requests() > before_limit_count,
        "expected limit_exceeded_requests to increment on post-commit stream limit exceeded"
    );
    drop(tcp);

    // 5. 声明 Content-Length 与实际发送 Body 不一致：服务级（Tower）与真实 TCP 分帧行为
    // 5a. 服务级：小 Content-Length 伪造无法绕过 64 字节硬上限；重复/冲突头返 400
    use http_body_util::BodyExt as _;

    let spoof_req = Request::builder()
        .method("POST")
        .uri("/widen")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_LENGTH, "4")
        .body(Body::from(vec![b'z'; 80]))
        .unwrap();
    let spoof_res = srv.app.clone().oneshot(spoof_req).await.unwrap();
    assert_eq!(spoof_res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let spoof_body = spoof_res.into_body().collect().await.unwrap().to_bytes();
    let spoof_json: Value = serde_json::from_slice(&spoof_body).unwrap();
    assert_eq!(spoof_json["error"]["code"], "payload_too_large");

    let dup_cl_req = Request::builder()
        .method("POST")
        .uri("/widen")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_LENGTH, "5")
        .header(header::CONTENT_LENGTH, "10")
        .body(Body::from("12345"))
        .unwrap();
    let dup_cl_res = srv.app.clone().oneshot(dup_cl_req).await.unwrap();
    assert_eq!(dup_cl_res.status(), StatusCode::BAD_REQUEST);
    let dup_body = dup_cl_res.into_body().collect().await.unwrap().to_bytes();
    let dup_json: Value = serde_json::from_slice(&dup_body).unwrap();
    assert_eq!(dup_json["error"]["code"], "bad_request");
    wait_active_zero(&srv.app).await;

    // 5b. TCP 分帧：声明 Content-Length: 20 但只发 5 字节即半关闭写端 -> 服务端返 400 或中止，不挂起且许可归零
    let mut short_conn = TcpStream::connect(srv.addr).await.unwrap();
    short_conn
        .write_all(b"POST /widen HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\n\r\nhello")
        .await
        .unwrap();
    short_conn.shutdown().await.unwrap();
    let mut short_resp = Vec::new();
    let short_read = tokio::time::timeout(
        Duration::from_secs(2),
        short_conn.read_to_end(&mut short_resp),
    )
    .await
    .expect("incomplete Content-Length body must not hang");
    match short_read {
        Ok(0) | Err(_) => {}
        Ok(_) => {
            let txt = String::from_utf8_lossy(&short_resp);
            assert!(
                txt.starts_with("HTTP/1.1 400"),
                "expected 400 or close on truncated body, got {txt}"
            );
        }
    }
    drop(short_conn);
    wait_active_zero(&srv.app).await;

    // 5c. TCP 分帧：声明 Content-Length: 5 却紧跟额外字节 -> 首请求严格只收 5 字节；
    //     紧随合法管线请求精确分帧成功，紧随畸形请求行严格返回 400 且由服务端关闭连接。
    let mut pipe_ok = TcpStream::connect(srv.addr).await.unwrap();
    pipe_ok
        .write_all(
            b"POST /widen HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhelloPOST /widen HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        )
        .await
        .unwrap();
    pipe_ok.flush().await.unwrap();
    let mut pipe_carry = Vec::new();
    let p1 = tokio::time::timeout(
        Duration::from_secs(2),
        read_keepalive_http_response(&mut pipe_ok, &mut pipe_carry, false),
    )
    .await
    .expect("read first pipelined response")
    .expect("parse first pipelined response");
    assert_eq!(p1.status, StatusCode::OK);
    assert_eq!(p1.json()["len"], 5);
    assert_eq!(p1.json()["text"], "hello");

    let p2 = tokio::time::timeout(
        Duration::from_secs(2),
        read_keepalive_http_response(&mut pipe_ok, &mut pipe_carry, false),
    )
    .await
    .expect("read second pipelined response")
    .expect("parse second pipelined response");
    assert_eq!(p2.status, StatusCode::OK);
    assert_eq!(p2.json()["len"], 2);
    assert_eq!(p2.json()["text"], "hi");
    assert!(
        pipe_carry.is_empty(),
        "expected no unread bytes buffered in pipe_carry before EOF probe, got {} bytes",
        pipe_carry.len()
    );
    let mut eof_probe = [0u8; 16];
    let eof_n = pipe_ok.read(&mut eof_probe).await.expect("eof after close");
    assert_eq!(eof_n, 0, "expected clean TCP EOF after Connection: close");
    drop(pipe_ok);

    let mut over_wire = TcpStream::connect(srv.addr).await.unwrap();
    over_wire
        .write_all(
            b"POST /widen HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\nhelloBADREQ\r\n\r\n",
        )
        .await
        .unwrap();
    over_wire.flush().await.unwrap();
    let mut carry = Vec::new();
    let first_r = tokio::time::timeout(
        Duration::from_secs(2),
        read_keepalive_http_response(&mut over_wire, &mut carry, false),
    )
    .await
    .expect("read first fixed-length response")
    .expect("parse first response");
    assert_eq!(first_r.status, StatusCode::OK);
    assert_eq!(first_r.json()["len"], 5);
    assert_eq!(first_r.json()["text"], "hello");

    let resp2 = tokio::time::timeout(
        Duration::from_secs(2),
        read_keepalive_http_response(&mut over_wire, &mut carry, false),
    )
    .await
    .expect("malformed trailing bytes must yield immediate 400 without timeout")
    .expect("must parse valid 400 HTTP response for trailing garbage");
    assert_eq!(resp2.status, StatusCode::BAD_REQUEST);
    assert!(
        carry.is_empty(),
        "expected no unread bytes buffered in carry before EOF probe, got {} bytes",
        carry.len()
    );
    match over_wire.read(&mut eof_probe).await {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("expected EOF after 400 close, got {n} trailing bytes"),
    }
    drop(over_wire);
    wait_active_zero(&srv.app).await;

    srv.shutdown().await;
}

#[tokio::test]
async fn tcp_timeouts_precommit_and_silent_stream_disconnect_cancel_upstream() {
    let precommit_entered = Arc::new(Notify::new());
    let precommit_dropped = Arc::new(AtomicBool::new(false));
    let stream_cancelled = Arc::new(AtomicBool::new(false));

    let entered_route = Arc::clone(&precommit_entered);
    let dropped_route = Arc::clone(&precommit_dropped);
    let cancelled_route = Arc::clone(&stream_cancelled);

    async fn ping() -> ApiOk<Value> {
        ApiOk::new(json!({ "ok": true }))
    }

    async fn read_body(raw: RawRequest) -> KastronResult<ApiOk<Value>> {
        let b = raw.into_limited_bytes(1024).await?;
        Ok(ApiOk::new(json!({ "len": b.len() })))
    }

    async fn slow_handler() -> ApiOk<Value> {
        tokio::time::sleep(Duration::from_millis(350)).await;
        ApiOk::new(json!({ "ok": true }))
    }

    async fn live_stream() -> http::Response<Body> {
        let mut interval = tokio::time::interval(Duration::from_millis(20));
        interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let body = TickStreamBody {
            first_sent: false,
            interval,
        };
        http::Response::new(Body::new(body))
    }

    let app = KastronApp::builder()
        .header_read_timeout(Duration::from_millis(80))
        .body_read_timeout(Duration::from_millis(80))
        .handler_header_timeout(Duration::from_millis(250))
        .stream_idle_timeout(Duration::from_millis(120))
        .max_concurrency(4)
        .route(
            RouteSpec::get("ping", "/ping", AccessPolicy::public()),
            ping,
        )
        .route(
            RouteSpec::post("read", "/read", AccessPolicy::public()),
            read_body,
        )
        .route(
            RouteSpec::get("slow", "/slow", AccessPolicy::public()),
            slow_handler,
        )
        .route(
            RouteSpec::get("live", "/stream-live", AccessPolicy::public()),
            live_stream,
        )
        .route(
            RouteSpec::get("precommit", "/slow-precommit", AccessPolicy::public()),
            move || {
                let entered = Arc::clone(&entered_route);
                let dropped = Arc::clone(&dropped_route);
                async move {
                    let _guard = FlagOnDrop { flag: dropped };
                    entered.notify_waiters();
                    std::future::pending::<ApiOk<Value>>().await
                }
            },
        )
        .route(
            RouteSpec::get("silent", "/silent-stream", AccessPolicy::public()),
            move || {
                let cancelled = Arc::clone(&cancelled_route);
                async move {
                    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
                    let _ = tx.send(Ok(Bytes::from_static(b"first-chunk\n"))).await;
                    let upstream = tokio::spawn(async move {
                        let _keep_tx = tx;
                        let _guard = FlagOnDrop { flag: cancelled };
                        std::future::pending::<()>().await;
                    });
                    let guard = StreamCancelGuard::from_join_handle(&upstream);
                    let mut res = http::Response::new(Body::from_stream(RxStream(rx)));
                    guard.attach_to_response(&mut res);
                    res
                }
            },
        )
        .build()
        .expect("build timeout & disconnect app");
    let srv = RunningServer::spawn(app).await;

    // 1. 慢发请求头触发 Hyper header_read_timeout 断开
    let mut slow_hdr = TcpStream::connect(srv.addr).await.unwrap();
    slow_hdr
        .write_all(b"GET /ping HTTP/1.1\r\nHost: slow")
        .await
        .unwrap();
    let mut probe = [0u8; 64];
    let hdr_res = tokio::time::timeout(Duration::from_millis(600), slow_hdr.read(&mut probe))
        .await
        .expect("slow header connection must close before timeout");
    match hdr_res {
        Ok(0) | Err(_) => {}
        Ok(n) => {
            let text = String::from_utf8_lossy(&probe[..n]);
            assert!(text.contains("408") || text.contains("400"));
        }
    }
    drop(slow_hdr);

    // 2. 慢发 chunked Body 帧触发 408 Request Timeout
    let mut slow_body = TcpStream::connect(srv.addr).await.unwrap();
    slow_body
        .write_all(
            b"POST /read HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
        )
        .await
        .unwrap();
    slow_body.flush().await.unwrap();
    let r_408 = tokio::time::timeout(
        Duration::from_millis(800),
        read_http_response(&mut slow_body, false),
    )
    .await
    .expect("slow chunked body must return 408")
    .expect("read 408 response");
    assert_eq!(r_408.status, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(r_408.json()["error"]["code"], "request_timeout");
    drop(slow_body);
    wait_active_zero(&srv.app).await;

    // 3. Handler 响应头超时触发 504 Gateway Timeout
    let r_504 = send_simple(srv.addr, "GET", "/slow").await;
    assert_eq!(r_504.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(r_504.json()["error"]["code"], "gateway_timeout");
    assert!(r_504.headers.contains_key("x-request-id"));
    wait_active_zero(&srv.app).await;

    // 4. 提交前断连：在响应头返回前断开 TCP，handler Future 须立即被取消且计入 cancelled_requests
    let mut pre_conn = TcpStream::connect(srv.addr).await.unwrap();
    pre_conn
        .write_all(b"GET /slow-precommit HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    pre_conn.flush().await.unwrap();
    precommit_entered.notified().await;
    assert_eq!(srv.app.active_requests(), 1);
    let cancelled_before_pre = srv.app.cancelled_requests();
    drop(pre_conn);

    tokio::time::timeout(Duration::from_millis(200), async {
        while !precommit_dropped.load(Ordering::SeqCst) || srv.app.active_requests() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("pre-commit disconnect must cancel handler before handler_header_timeout");
    assert!(srv.app.cancelled_requests() > cancelled_before_pre);

    // 5. 静默流中断连：附带 pipelined 字节，断连后 StreamCancelGuard 须立刻中止上游任务
    let mut silent_conn = TcpStream::connect(srv.addr).await.unwrap();
    silent_conn
        .write_all(
            b"GET /silent-stream HTTP/1.1\r\nHost: localhost\r\n\r\nGET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
    silent_conn.flush().await.unwrap();
    let mut head_buf = vec![0u8; 512];
    let mut read_total = 0;
    while read_total < head_buf.len() {
        let n = tokio::time::timeout(
            Duration::from_millis(500),
            silent_conn.read(&mut head_buf[read_total..]),
        )
        .await
        .expect("read silent stream first chunk")
        .expect("silent stream io");
        assert!(n > 0);
        read_total += n;
        if find_subslice(&head_buf[..read_total], b"first-chunk\n").is_some() {
            break;
        }
    }
    assert!(String::from_utf8_lossy(&head_buf[..read_total]).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(srv.app.active_requests(), 1);
    let cancelled_before_stream = srv.app.cancelled_requests();

    drop(silent_conn);
    tokio::time::timeout(Duration::from_millis(100), async {
        while !stream_cancelled.load(Ordering::SeqCst) || srv.app.active_requests() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("silent stream disconnect must cancel StreamCancelGuard immediately");
    assert!(srv.app.cancelled_requests() > cancelled_before_stream);

    // 6. 活跃流中断连（TickStreamBody）
    let mut live_conn = TcpStream::connect(srv.addr).await.unwrap();
    live_conn
        .write_all(b"GET /stream-live HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut live_buf = [0u8; 256];
    let _ = live_conn.read(&mut live_buf).await.unwrap();
    drop(live_conn);
    wait_active_zero(&srv.app).await;

    srv.shutdown().await;
}
