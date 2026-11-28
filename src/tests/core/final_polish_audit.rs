use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderValue, Method, StatusCode, header};
use http_body::Body as HttpBody;
use http_body_util::BodyExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::tests::req_builder;
use crate::{AccessPolicy, ApiOk, KastronApp, KastronError, KastronServer, RawRequest, RouteSpec};

struct CountingWake(AtomicUsize);

impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// 1. Upgrade `Waker` 注册表 O(1) 注销与 `drain_timeout` 强退无残留验收（M1）：
#[test]
fn conn_io_lease_deregisters_waker_and_permit_on_drop_and_force_abort() {
    let registry = Arc::new(crate::server::ServerIoRegistry::default());
    let sem = Arc::new(tokio::sync::Semaphore::new(4));

    for _ in 0..64 {
        let p1 = sem.clone().try_acquire_owned().unwrap();
        let p2 = sem.clone().try_acquire_owned().unwrap();
        let l1 = registry.register_connection(p1);
        let l2 = registry.register_connection(p2);

        let w1 = std::task::Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
        let w1_new = std::task::Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));
        let w2 = std::task::Waker::from(Arc::new(CountingWake(AtomicUsize::new(0))));

        registry.register_io_waker(l1.conn_id, &w1);
        registry.register_io_waker(l1.conn_id, &w1_new);
        registry.register_io_waker(l2.conn_id, &w2);
        assert_eq!(registry.tracked_waker_count(), 2);
        assert_eq!(registry.tracked_permit_count(), 2);

        drop(l1);
        assert_eq!(registry.tracked_waker_count(), 1);
        assert_eq!(registry.tracked_permit_count(), 1);
        drop(l2);
        assert_eq!(registry.tracked_waker_count(), 0);
        assert_eq!(registry.tracked_permit_count(), 0);
        assert_eq!(sem.available_permits(), 4);
    }

    // 模拟 `drain_timeout` 到期仍有未释放的独立 `Upgraded` 租约：立即回收许可、唤醒并禁止后续残留插入。
    let lingering_permit = sem.clone().try_acquire_owned().unwrap();
    let lingering_lease = registry.register_connection(lingering_permit);
    let wake_counter = Arc::new(CountingWake(AtomicUsize::new(0)));
    let waker = std::task::Waker::from(Arc::clone(&wake_counter));
    registry.register_io_waker(lingering_lease.conn_id, &waker);
    assert_eq!(sem.available_permits(), 3);

    registry.force_abort_all();
    assert_eq!(sem.available_permits(), 4);
    assert_eq!(registry.tracked_waker_count(), 0);
    assert_eq!(registry.tracked_permit_count(), 0);
    assert_eq!(wake_counter.0.load(Ordering::Relaxed), 1);

    registry.register_io_waker(lingering_lease.conn_id, &waker);
    assert_eq!(registry.tracked_waker_count(), 0);
    assert_eq!(wake_counter.0.load(Ordering::Relaxed), 2);
    drop(lingering_lease);
    assert_eq!(registry.active_count(), 0);
}

/// 2. 业务主动返回带正文/流式 `413` 完整送达且不误计 `limit_exceeded` 验收（H5）：
#[tokio::test]
async fn business_returned_413_delivers_full_body_without_incrementing_limit_exceeded() {
    let app = KastronApp::builder()
        .max_body_bytes(16)
        .route(
            RouteSpec::post("biz_413_fixed", "/biz-413-fixed", AccessPolicy::public()),
            || async {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "tenant storage quota reached",
                )
            },
        )
        .route(
            RouteSpec::post("biz_413_stream", "/biz-413-stream", AccessPolicy::public()),
            || async {
                let chunks = [
                    Ok::<Bytes, Infallible>(Bytes::from_static(b"part1-")),
                    Ok::<Bytes, Infallible>(Bytes::from_static(b"part2")),
                ];
                let mut res = Response::new(Body::from_stream(futures_stream_iter(chunks)));
                *res.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
                res
            },
        )
        .route(
            RouteSpec::post("fw_413", "/fw-413", AccessPolicy::public()),
            |req: RawRequest| async move {
                let b = req.into_limited_bytes(16).await?;
                Ok::<_, KastronError>(ApiOk::new(json!({ "len": b.len() })))
            },
        )
        .build()
        .unwrap();

    for (uri, expected) in [
        ("/biz-413-fixed", &b"tenant storage quota reached"[..]),
        ("/biz-413-stream", &b"part1-part2"[..]),
    ] {
        let req = req_builder()
            .method(Method::POST)
            .uri(uri)
            .body(Body::from("ok"))
            .unwrap();
        let res = app.clone().into_service().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], expected);
    }
    assert_eq!(app.stats().limit_exceeded, 0);
    assert_eq!(app.stats().completed, 2);

    let over_req = req_builder()
        .method(Method::POST)
        .uri("/fw-413")
        .body(Body::from("0123456789abcdefX"))
        .unwrap();
    let over_res = app.clone().into_service().oneshot(over_req).await.unwrap();
    assert_eq!(over_res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let _ = over_res.into_body().collect().await.unwrap();
    assert_eq!(app.stats().limit_exceeded, 1);
}

fn futures_stream_iter<T: Send, const N: usize>(items: [T; N]) -> impl Stream<Item = T> + Send {
    struct ArrayStream<T, const N: usize> {
        items: [Option<T>; N],
        idx: usize,
    }
    impl<T, const N: usize> Unpin for ArrayStream<T, N> {}
    impl<T: Send, const N: usize> Stream for ArrayStream<T, N> {
        type Item = T;
        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<T>> {
            if self.idx >= N {
                return Poll::Ready(None);
            }
            let idx = self.idx;
            self.idx += 1;
            Poll::Ready(self.items[idx].take())
        }
    }
    ArrayStream {
        items: items.map(Some),
        idx: 0,
    }
}

struct CountingEndStreamBody {
    calls: Arc<AtomicUsize>,
    done: bool,
}

impl HttpBody for CountingEndStreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if self.done {
            Poll::Ready(None)
        } else {
            self.done = true;
            Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(b"ok")))))
        }
    }

    fn is_end_stream(&self) -> bool {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.done
    }
}

/// 3. 收口联合验证：`is_end_stream` 预探单次复用、同 challenge 重复 `auth-param` 清洗与恰好 `16 KiB` 分片 chunk 行一致性：
#[tokio::test]
async fn surgical_polish_end_stream_once_duplicate_auth_param_and_exact_16k_split_chunk_line() {
    let end_stream_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&end_stream_calls);

    let app = KastronApp::builder()
        .route(
            RouteSpec::get("probe_once", "/probe-once", AccessPolicy::public()),
            move || {
                let c = Arc::clone(&calls_ref);
                async move {
                    Response::new(Body::new(CountingEndStreamBody {
                        calls: c,
                        done: false,
                    }))
                }
            },
        )
        .route(
            RouteSpec::get("dup_param", "/dup-param", AccessPolicy::public()),
            || async {
                let mut res = Response::new(Body::empty());
                *res.status_mut() = StatusCode::UNAUTHORIZED;
                res.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static(r#"Bearer realm="a", REALM="b""#),
                );
                res
            },
        )
        .route(
            RouteSpec::get("two_schemes", "/two-schemes", AccessPolicy::public()),
            || async {
                let mut res = Response::new(Body::empty());
                *res.status_mut() = StatusCode::UNAUTHORIZED;
                res.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static(r#"Bearer realm="a", Basic realm="b""#),
                );
                res
            },
        )
        .route(
            RouteSpec::post("echo_len", "/echo-len", AccessPolicy::public()),
            |req: RawRequest| async move {
                let b = req.into_limited_bytes(1024).await?;
                Ok::<_, KastronError>(ApiOk::new(json!({ "len": b.len() })))
            },
        )
        .build()
        .unwrap();

    // 3a. `is_end_stream()` 在提交构造期仅被预探一次，包装 `KastronResponseBody` 时直接复用
    let r1 = req_builder()
        .uri("/probe-once")
        .body(Body::empty())
        .unwrap();
    let res1 = app.clone().into_service().oneshot(r1).await.unwrap();
    assert_eq!(end_stream_calls.load(Ordering::Relaxed), 1);
    assert_eq!(res1.into_body().collect().await.unwrap().to_bytes(), "ok");

    // 3b. 同一 challenge 内大小写不敏感重复 auth-param 回退为合法 `Bearer`；跨 challenge 同名参数合法保留
    let dup_res = app
        .clone()
        .into_service()
        .oneshot(req_builder().uri("/dup-param").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        dup_res.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );

    let two_res = app
        .clone()
        .into_service()
        .oneshot(
            req_builder()
                .uri("/two-schemes")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        two_res.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        r#"Bearer realm="a", Basic realm="b""#
    );

    // 3c. 恰好 16384 字节 chunk-size 行在 `\r` 与 `\n` 跨 TCP 分包时仍与单包一致成功通过
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = KastronServer::new(listener, app);
    let addr = server.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        server
            .run_with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
    });

    let mut exact_line = Vec::with_capacity(16385);
    exact_line.extend_from_slice(b"3;");
    exact_line.resize(16384, b'x');
    exact_line.push(b'\r');

    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"POST /echo-len HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    sock.write_all(&exact_line).await.unwrap();
    sock.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    sock.write_all(b"\nabc\r\n0\r\n\r\n").await.unwrap();
    sock.flush().await.unwrap();

    let mut raw_resp = Vec::new();
    sock.read_to_end(&mut raw_resp).await.unwrap();
    let text = String::from_utf8_lossy(&raw_resp);
    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\n") && text.contains(r#""len":3"#),
        "exact 16 KiB chunk-size line split between CR and LF must succeed, got: {text}"
    );

    let _ = tx.send(());
    srv.await.unwrap().unwrap();
}
