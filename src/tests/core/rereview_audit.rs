use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request as AxumRequest;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderValue, Method, StatusCode, header};
use http_body::Body as HttpBody;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tower::ServiceExt;

use crate::tests::{ChunkedSimBody, dummy_ok, read_json_response, req_builder};
use crate::{
    AccessPolicy, ApiOk, ErrorRenderContext, ErrorRenderer, FallbackSpec, KastronApp, KastronError,
    KastronResponseBody, KastronResult, KastronServer, RawRequest, RenderedError, ResponseLease,
    RouteSpec, StreamCancelGuard, ValidJson,
};

/// 1. 写背压独立写进展期限验收（High H6）：
/// 慢读客户端不读取响应导致服务端 TCP 写缓冲满、Hyper 停止轮询 `poll_frame` 时，
/// `Http1WireInspector` 写端计时器必须在期限内主动报错断开连接，归还连接与请求许可并取消上游任务。
#[tokio::test]
async fn slow_reader_write_backpressure_times_out_and_releases_permits_and_upstream() {
    let upstream_aborted = Arc::new(AtomicBool::new(false));
    let abort_flag = Arc::clone(&upstream_aborted);

    let app = KastronApp::builder()
        .max_concurrency(1)
        .max_connections(1)
        .stream_idle_timeout(Duration::from_millis(120))
        .route(
            RouteSpec::get("flood", "/flood", AccessPolicy::public()),
            move || {
                let flag = Arc::clone(&abort_flag);
                async move {
                    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(8);
                    let chunk = Bytes::from(vec![b'Z'; 64 * 1024]);
                    let upstream =
                        tokio::spawn(
                            async move { while tx.send(Ok(chunk.clone())).await.is_ok() {} },
                        );
                    let guard = StreamCancelGuard::new(move || {
                        upstream.abort();
                        flag.store(true, Ordering::SeqCst);
                    });

                    struct RxStream(mpsc::Receiver<Result<Bytes, Infallible>>);
                    impl Stream for RxStream {
                        type Item = Result<Bytes, Infallible>;
                        fn poll_next(
                            mut self: Pin<&mut Self>,
                            cx: &mut Context<'_>,
                        ) -> Poll<Option<Self::Item>> {
                            self.0.poll_recv(cx)
                        }
                    }

                    let mut res = Response::new(Body::from_stream(RxStream(rx)));
                    guard.attach_to_response(&mut res);
                    res
                }
            },
        )
        .build()
        .unwrap();

    let app_obs = app.clone();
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

    // 客户端发请求后一个字节都不读，并保持 socket 存活制造持续写背压
    let mut stalled_client = TcpStream::connect(addr).await.unwrap();
    stalled_client
        .write_all(b"GET /flood HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if upstream_aborted.load(Ordering::SeqCst)
                && app_obs.available_permits() == 1
                && app_obs.available_connection_permits() == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("write backpressure stall must abort connection, cancel upstream, and release permits");

    drop(stalled_client);
    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}

/// 2. `101 Upgrade` 连接许可归口与停机取消验收（High M1）：
/// 成功升级移交至 `Upgraded` 后仍计入 `max_connections`（新连接快速返回 `503 + Retry-After: 1`），
/// 且在服务端优雅停机时主动中断升级流并归还连接许可。
#[tokio::test]
async fn upgraded_connection_retains_max_connections_permit_and_closes_on_graceful_shutdown() {
    let upgrade_ready = Arc::new(Notify::new());
    let upgrade_exited = Arc::new(AtomicBool::new(false));

    let ready_route = Arc::clone(&upgrade_ready);
    let exited_route = Arc::clone(&upgrade_exited);

    async fn upgrade_handler(
        ready: Arc<Notify>,
        exited: Arc<AtomicBool>,
        mut req: AxumRequest,
    ) -> Response {
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut io = TokioIo::new(upgraded);
                ready.notify_waiters();
                let mut buf = [0u8; 32];
                let _ = io.read(&mut buf).await;
                exited.store(true, Ordering::SeqCst);
            }
        });
        let mut res = Response::new(Body::empty());
        *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        res.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        res.headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("kastron-proto"));
        res
    }

    let app = KastronApp::builder()
        .max_connections(1)
        .route(
            RouteSpec::get("ws", "/ws", AccessPolicy::public()),
            move |req: AxumRequest| {
                upgrade_handler(Arc::clone(&ready_route), Arc::clone(&exited_route), req)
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
            .drain_timeout(Duration::from_millis(300))
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let ready_waiter = upgrade_ready.notified();
    let mut up_client = TcpStream::connect(addr).await.unwrap();
    up_client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: kastron-proto\r\n\r\n",
        )
        .await
        .unwrap();

    let mut head_buf = [0u8; 256];
    let n = up_client.read(&mut head_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&head_buf[..n]).starts_with("HTTP/1.1 101"));
    ready_waiter.await;

    // HTTP 连接 future 虽已完成移交，但活跃升级连接仍必须占用唯一的 `max_connections` 槽位
    assert_eq!(app_obs.active_connections(), 1);
    assert_eq!(app_obs.available_connection_permits(), 0);

    let mut second_conn = TcpStream::connect(addr).await.unwrap();
    second_conn
        .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut reject_buf = Vec::new();
    second_conn.read_to_end(&mut reject_buf).await.unwrap();
    let reject_str = String::from_utf8_lossy(&reject_buf);
    assert!(reject_str.starts_with("HTTP/1.1 503"), "got {reject_str}");
    assert!(reject_str.to_ascii_lowercase().contains("retry-after: 1"));

    // 触发优雅停机：升级任务必须收到连接中断信号退出并归还连接许可
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(1), server_task)
        .await
        .expect("server must shut down upgraded connection within drain window")
        .unwrap()
        .unwrap();
    assert!(upgrade_exited.load(Ordering::SeqCst));
    assert_eq!(app_obs.active_connections(), 0);
    assert_eq!(app_obs.available_connection_permits(), 1);
    drop(up_client);
}

/// 3. Wire `CONNECT + TE + CL` 返 400 与长 chunk-size 行完整包/分片包一致断连测试（Medium 4 & 5）。
#[tokio::test]
async fn wire_rejects_connect_te_cl_and_consistently_terminates_oversized_chunk_lines() {
    async fn echo_post(req: RawRequest) -> KastronResult<ApiOk<Value>> {
        let bytes = req.into_limited_bytes(1024).await?;
        Ok(ApiOk::new(json!({ "len": bytes.len() })))
    }

    let app = KastronApp::builder()
        .route(
            RouteSpec::post("echo", "/echo", AccessPolicy::public()),
            echo_post,
        )
        .route(
            RouteSpec::new(
                "conn_route",
                Method::CONNECT,
                "/tunnel",
                AccessPolicy::public(),
            ),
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

    // CONNECT 携带 TE + CL 必须在分帧检查阶段直接拒绝 400，不得跳过检查命中 200/405
    {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(
            b"CONNECT /tunnel HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 400"),
            "expected 400 for CONNECT+TE+CL, got {text}"
        );
    }

    // >16 KiB 超长 chunk-size 行在「单包完整发送」与「分两片发送」两种分包方式下均一致终止连接
    let over_ext = "e".repeat(17 * 1024);
    let head = "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunk_line = format!("3;ext={over_ext}\r\nabc\r\n0\r\n\r\n");

    for split_mode in [false, true] {
        let mut conn = TcpStream::connect(addr).await.unwrap();
        if !split_mode {
            let full = format!("{head}{chunk_line}");
            let _ = conn.write_all(full.as_bytes()).await;
        } else {
            conn.write_all(head.as_bytes()).await.unwrap();
            let mid = chunk_line.len() / 2;
            let _ = conn.write_all(&chunk_line.as_bytes()[..mid]).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = conn.write_all(&chunk_line.as_bytes()[mid..]).await;
        }
        let mut buf = Vec::new();
        let _ = conn.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf);
        assert!(
            !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.1 431"),
            "oversized chunk-size line (split={split_mode}) must terminate connection without 200/431: {text}"
        );
    }

    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}

/// 4. 原生 `Body` `size_hint` 不 panic + 结构化 413、回退 500 不被旧超限中止、客户端 IP 头剥离、
/// 流式 HEAD 省略 `Content-Length`、直接 401 严格 challenge 兜底、租约精确单次释放、RFC 6838 子类型校验。
#[tokio::test]
async fn body_size_hint_fallback_500_streaming_head_ip_strip_401_challenge_lease_once_and_rfc6838()
{
    // L2：自定义租约在空体、正常流结束、中途取消 Drop 三条路径均严格只调用一次 `release()`
    #[derive(Clone)]
    struct CountingLease(Arc<AtomicUsize>);
    impl ResponseLease for CountingLease {
        fn release(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let c_empty = Arc::new(AtomicUsize::new(0));
    drop(KastronResponseBody::with_lease(
        Body::empty(),
        CountingLease(Arc::clone(&c_empty)),
        None,
    ));
    assert_eq!(c_empty.load(Ordering::SeqCst), 1);

    let c_normal = Arc::new(AtomicUsize::new(0));
    let normal_body = KastronResponseBody::with_lease(
        Body::from("hello"),
        CountingLease(Arc::clone(&c_normal)),
        None,
    );
    let _ = normal_body.collect().await.unwrap();
    assert_eq!(c_normal.load(Ordering::SeqCst), 1);

    let c_cancel = Arc::new(AtomicUsize::new(0));
    let cancel_body = KastronResponseBody::with_lease(
        Body::new(ChunkedSimBody::from_slices(&[b"part1", b"part2"])),
        CountingLease(Arc::clone(&c_cancel)),
        None,
    );
    drop(cancel_body);
    assert_eq!(c_cancel.load(Ordering::SeqCst), 1);

    // H5：提交前发现 413 但自定义 ErrorRenderer 失败回退 500 时，必须完整发送 500 错误体而不被旧超限标记中止
    struct FailOn413Renderer;
    impl ErrorRenderer for FailOn413Renderer {
        fn render(&self, ctx: &ErrorRenderContext<'_>) -> RenderedError {
            if ctx.status() == StatusCode::PAYLOAD_TOO_LARGE {
                let mut bad_map = std::collections::BTreeMap::new();
                bad_map.insert((1, 2), "fail_json");
                return RenderedError::json(&bad_map);
            }
            crate::ErrorRenderer::render(&crate::DefaultJsonErrorRenderer, ctx)
        }
    }

    // H1：提取原生 `axum::body::Body`，先查 `size_hint()` 验证不触发 set_upper 断言 panic，再 collect 触发结构化 413
    async fn native_body_extractor(body: Body) -> KastronResult<ApiOk<Value>> {
        let hint = body.size_hint();
        assert!(hint.lower() <= hint.upper().unwrap_or(u64::MAX));
        let collected = body
            .collect()
            .await
            .map_err(|_| KastronError::bad_request("body err"))?;
        Ok(ApiOk::new(json!({ "n": collected.to_bytes().len() })))
    }

    async fn streaming_get_or_head() -> Response {
        Response::new(Body::new(ChunkedSimBody::from_slices(&[b"a", b"b"])))
    }

    async fn inspect_headers(req: RawRequest) -> ApiOk<Value> {
        let keys: Vec<String> = req
            .headers()
            .keys()
            .map(|k| k.as_str().to_owned())
            .collect();
        ApiOk::new(json!({ "keys": keys }))
    }

    async fn raw_401_missing_challenge() -> Response {
        (StatusCode::UNAUTHORIZED, "raw unauthorized").into_response()
    }

    async fn raw_401_malformed_challenge() -> Response {
        let mut res = (StatusCode::UNAUTHORIZED, "bad challenge").into_response();
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer bad_param_without_eq?"),
        );
        res
    }

    #[derive(Deserialize)]
    struct Item {
        x: i32,
    }
    async fn json_ep(ValidJson(it): ValidJson<Item>) -> ApiOk<Value> {
        ApiOk::new(json!({ "x": it.x }))
    }

    let app_500_fallback = KastronApp::builder()
        .max_body_bytes(16)
        .with_error_renderer(FailOn413Renderer)
        .route(
            RouteSpec::post("nb", "/native-body", AccessPolicy::public()),
            native_body_extractor,
        )
        .build()
        .unwrap();

    // 定长超限 -> 413 渲染失败回退 500 -> 完整读出 500 JSON 错误体而不报错中止
    let req_fb500 = req_builder()
        .method(Method::POST)
        .uri("/native-body")
        .header(header::CONTENT_LENGTH, "32")
        .body(Body::from(vec![b'a'; 32]))
        .unwrap();
    let (st, _, body) =
        read_json_response(app_500_fallback.oneshot(req_fb500).await.unwrap()).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"]["code"], "internal_error");

    let app = KastronApp::builder()
        .max_body_bytes(16)
        .route(
            RouteSpec::post("nb", "/native-body", AccessPolicy::public()),
            native_body_extractor,
        )
        .route(
            RouteSpec::get("stream", "/stream", AccessPolicy::public()),
            streaming_get_or_head,
        )
        .route(
            RouteSpec::get("hdrs", "/hdrs", AccessPolicy::public()),
            inspect_headers,
        )
        .route(
            RouteSpec::get("u1", "/raw-401-none", AccessPolicy::public()),
            raw_401_missing_challenge,
        )
        .route(
            RouteSpec::get("u2", "/raw-401-bad", AccessPolicy::public()),
            raw_401_malformed_challenge,
        )
        .route(
            RouteSpec::post("json", "/json", AccessPolicy::public()),
            json_ep,
        )
        .fallback(
            FallbackSpec::new("fb_stream", AccessPolicy::public()),
            streaming_get_or_head,
        )
        .build()
        .unwrap();

    // H1：无 Content-Length 头但底层 `Body::from(vec![..; 32])` 具有 `exact = 32 > 16` 时，
    // 查询 `size_hint()` 不 panic 且最终返回结构化 413 JSON
    let req_known_over = req_builder()
        .method(Method::POST)
        .uri("/native-body")
        .body(Body::from(vec![b'k'; 32]))
        .unwrap();
    let (st, _, body) =
        read_json_response(app.clone().oneshot(req_known_over).await.unwrap()).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"]["code"], "payload_too_large");

    // M5：普通路由与自定义 fallback 的未知长度流式响应处理 HEAD 时，均不误补 `Content-Length: 0`
    for uri in ["/stream", "/unmatched-stream-fb"] {
        let head_req = req_builder()
            .method(Method::HEAD)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(head_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            !res.headers().contains_key(header::CONTENT_LENGTH),
            "streaming HEAD on {uri} must omit Content-Length"
        );
        assert!(
            res.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
    }

    // M4：`X-Forwarded-For` / `X-Real-IP` / `True-Client-IP` / `CF-Connecting-IP` 默认剥离
    let ip_req = req_builder()
        .uri("/hdrs")
        .header("X-Forwarded-For", "1.2.3.4")
        .header("X-Real-IP", "1.2.3.4")
        .header("X-Client-IP", "1.2.3.4")
        .header("True-Client-IP", "1.2.3.4")
        .header("CF-Connecting-IP", "1.2.3.4")
        .body(Body::empty())
        .unwrap();
    let (st, _, body) = read_json_response(app.clone().oneshot(ip_req).await.unwrap()).await;
    assert_eq!(st, StatusCode::OK);
    let keys = body["keys"].as_array().unwrap();
    for stripped in [
        "x-forwarded-for",
        "x-real-ip",
        "x-client-ip",
        "true-client-ip",
        "cf-connecting-ip",
    ] {
        assert!(!keys.iter().any(|v| v.as_str() == Some(stripped)));
    }

    // M6：无元数据直接返回的 401（缺失或携带非法 challenge）均被统一出口补齐合法 `Bearer`
    for uri in ["/raw-401-none", "/raw-401-bad"] {
        let r = req_builder().uri(uri).body(Body::empty()).unwrap();
        let res = app.clone().oneshot(r).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer"
        );
    }

    // L3：拒绝 `application/*+json` 等通配符与非 RFC 6838 §4.2 具体子类型
    for bad_mime in [
        "application/*+json",
        "application/.json",
        "application/-foo+json",
    ] {
        let r = req_builder()
            .method(Method::POST)
            .uri("/json")
            .header(header::CONTENT_TYPE, bad_mime)
            .body(Body::from(r#"{"x":1}"#))
            .unwrap();
        let (st, _, _) = read_json_response(app.clone().oneshot(r).await.unwrap()).await;
        assert_eq!(
            st,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected 415 for {bad_mime}"
        );
    }
}
