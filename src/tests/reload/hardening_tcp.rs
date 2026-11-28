use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

use crate::tests::req_builder;
use crate::{
    AccessPolicy, ApiOk, DrainOutcome, InMemoryAuditSink, KastronApp, KastronModule, KastronServer,
    ModuleContext, ModuleFuture, ReloadConfig, RouteSpec, SnapshotCandidate, SnapshotPublisher,
};

struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, Infallible>>,
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(Some(Err(never))) => match never {},
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[tokio::test]
async fn h1_real_tcp_101_upgrade_transfers_snapshot_lease_and_aborts_on_drain_force_cancel() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let upgrade_ready = Arc::new(Notify::new());
    let upgrade_aborted = Arc::new(AtomicBool::new(false));
    let v1_module_shutdown = Arc::new(AtomicBool::new(false));

    struct UpgradeGuardModule(Arc<AtomicBool>);
    impl KastronModule for UpgradeGuardModule {
        fn name(&self) -> &'static str {
            "upgrade-v1"
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let flag = Arc::clone(&self.0);
            Box::pin(async move {
                flag.store(true, Ordering::Release);
                Ok(())
            })
        }
    }

    let ready_c = Arc::clone(&upgrade_ready);
    let aborted_c = Arc::clone(&upgrade_aborted);
    let v1_builder = KastronApp::builder().route(
        RouteSpec::get("ws.upgrade", "/ws", AccessPolicy::Public),
        move |mut req: axum::extract::Request| {
            let ready_c = Arc::clone(&ready_c);
            let aborted_c = Arc::clone(&aborted_c);
            async move {
                let on_upgrade = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    if let Ok(upgraded) = on_upgrade.await {
                        let mut io = TokioIo::new(upgraded);
                        ready_c.notify_one();
                        let mut buf = [0u8; 32];
                        let res = io.read(&mut buf).await;
                        if res.is_err() {
                            aborted_c.store(true, Ordering::Release);
                        }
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
        },
    );

    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(v1_builder)
            .with_module(UpgradeGuardModule(Arc::clone(&v1_module_shutdown))),
        audit,
        ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(80))
            .with_force_cancel_grace(Duration::from_millis(400)),
    )
    .await
    .expect("bootstrap");

    let v1_snap = publisher.current_snapshot();
    let server =
        KastronServer::bind_reloadable("127.0.0.1:0".parse().unwrap(), publisher.service())
            .await
            .expect("bind");
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .drain_timeout(Duration::from_secs(2))
            .run_with_graceful_shutdown(async move {
                let _ = sd_rx.await;
            })
            .await
            .expect("server exit");
    });

    // 真实 TCP 发起 101 Upgrade 握手，升级完成后保持空闲不关闭。
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: kastron-proto\r\n\r\n",
        )
        .await
        .unwrap();
    let mut head_buf = [0u8; 256];
    let n = client.read(&mut head_buf).await.unwrap();
    let head_str = String::from_utf8_lossy(&head_buf[..n]);
    assert!(head_str.starts_with("HTTP/1.1 101"), "got {head_str}");

    tokio::time::timeout(Duration::from_secs(1), upgrade_ready.notified())
        .await
        .expect("upgrade task must become ready");
    // 101 空响应头已交付 Hyper 后，升级 I/O 仍必须持有 v1 快照租约！
    assert_eq!(
        v1_snap.active_leases(),
        1,
        "101 upgraded I/O must retain v1 snapshot lease until closed"
    );

    // 发布 v2：v1 排空超时触发强取消 -> 立即中断升级 I/O、归零租约并关闭 v1 模块。
    let handle = publisher
        .publish(SnapshotCandidate::new(KastronApp::builder()))
        .await
        .expect("publish v2");
    let drain = handle.wait_drain().await;
    assert_eq!(
        drain.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        }
    );
    assert_eq!(v1_snap.active_leases(), 0);
    assert!(upgrade_aborted.load(Ordering::Acquire));
    assert!(v1_module_shutdown.load(Ordering::Acquire));

    drop(client);
    let _ = sd_tx.send(());
    server_task.await.unwrap();
    let _ = publisher.shutdown().await;
}

#[tokio::test]
async fn h2_real_tcp_write_backpressure_aborts_on_snapshot_force_cancel_and_unconverged_defers_shutdown()
 {
    // 1. 真实 TCP 写缓冲背压：客户端读完响应头后彻底停止读取，服务端持续灌入大块流，
    //    快照强取消必须直接在 `Http1WireInspector` 写路径中止连接，而不是卡死等 `Body::poll_frame`。
    let audit = Arc::new(InMemoryAuditSink::new());
    let v1_builder = KastronApp::builder()
        .stream_idle_timeout(Duration::from_secs(10))
        .route(
            RouteSpec::get("stream.flood", "/flood", AccessPolicy::Public),
            || async move {
                let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
                tokio::spawn(async move {
                    let chunk = Bytes::from(vec![b'A'; 64 * 1024]);
                    for _ in 0..512 {
                        if tx.send(Ok(chunk.clone())).await.is_err() {
                            break;
                        }
                    }
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::new(ChannelBody { rx }))
                    .unwrap()
            },
        );

    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(v1_builder),
        audit,
        ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(120))
            .with_force_cancel_grace(Duration::from_millis(500)),
    )
    .await
    .expect("bootstrap");

    let v1_snap = publisher.current_snapshot();
    let server =
        KastronServer::bind_reloadable("127.0.0.1:0".parse().unwrap(), publisher.service())
            .await
            .expect("bind");
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .drain_timeout(Duration::from_secs(2))
            .run_with_graceful_shutdown(async move {
                let _ = sd_rx.await;
            })
            .await
            .expect("server exit");
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"GET /flood HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    // 只读 16 字节响应头，然后彻底停止读取制造真实内核写缓冲背压。
    let mut tiny = [0u8; 16];
    client.read_exact(&mut tiny).await.unwrap();
    assert!(tiny.starts_with(b"HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(v1_snap.active_leases(), 1);

    let handle = publisher
        .publish(SnapshotCandidate::new(
            KastronApp::builder().stream_idle_timeout(Duration::from_secs(10)),
        ))
        .await
        .expect("publish v2");
    let drain = handle.wait_drain().await;
    assert_eq!(
        drain.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        },
        "write-backpressured connection must abort directly in wire write path and reclaim lease"
    );
    assert_eq!(v1_snap.active_leases(), 0);

    drop(client);
    let _ = sd_tx.send(());
    server_task.await.unwrap();
    let _ = publisher.shutdown().await;

    // 2. 宽限期结束后仍有未收敛残余租约：绝不提前调用 `on_shutdown`，待残余租约归零后再延迟停机。
    let shutdown_called = Arc::new(AtomicBool::new(false));
    struct DeferredMod(Arc<AtomicBool>);
    impl KastronModule for DeferredMod {
        fn name(&self) -> &'static str {
            "deferred-mod"
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let f = Arc::clone(&self.0);
            Box::pin(async move {
                f.store(true, Ordering::Release);
                Ok(())
            })
        }
    }

    let audit2 = Arc::new(InMemoryAuditSink::new());
    let pub2 = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(KastronApp::builder().route(
            RouteSpec::get("hold", "/hold", AccessPolicy::Public),
            || async { ApiOk::new(json!({ "ok": true })) },
        ))
        .with_module(DeferredMod(Arc::clone(&shutdown_called))),
        audit2,
        ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(40))
            .with_force_cancel_grace(Duration::from_millis(40)),
    )
    .await
    .expect("bootstrap pub2");
    let snap1 = pub2.current_snapshot();

    // 模拟未消费、未 drop 的响应体一直持有残余租约超过宽限期。
    let held_response = snap1
        .probe_request(req_builder().uri("/hold").body(Body::empty()).unwrap())
        .await
        .expect("probe on active snapshot");
    assert_eq!(snap1.active_leases(), 1);

    let h2 = pub2
        .publish(SnapshotCandidate::new(KastronApp::builder()))
        .await
        .expect("publish v2");
    let report = h2.wait_drain().await;
    assert_eq!(
        report.outcome,
        DrainOutcome::TimedOutUnconverged {
            active_at_timeout: 1,
            remaining_after_grace: 1,
        }
    );
    assert!(report.module_shutdown_deferred);
    assert!(
        !shutdown_called.load(Ordering::Acquire),
        "module on_shutdown MUST NOT run while residual leases remain > 0"
    );

    // 释放残余响应句柄后，延迟回收任务立即触发模块 `on_shutdown`。
    drop(held_response);
    for _ in 0..40 {
        if shutdown_called.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        shutdown_called.load(Ordering::Acquire),
        "deferred cleanup must run on_shutdown once residual leases reach 0"
    );
    let _ = pub2.shutdown().await;
}

#[tokio::test]
async fn explicit_content_length_flushed_before_body_eof_releases_lease_cleanly() {
    use crate::http::body::response::ConnInFlightSignal;
    use crate::reload::SnapshotVersion;
    use crate::reload::lease::SnapshotLeaseTracker;

    // 1. 状态机级验证：显式 Content-Length 响应写出完整帧并 flush 后，body 才返回 None 调用 mark_body_finished。
    let tracker = SnapshotLeaseTracker::new(SnapshotVersion(1));
    let lease = tracker.try_acquire().expect("acquire lease");
    let sig = ConnInFlightSignal::default();
    let seq = sig.alloc_seq();
    sig.mark_emitted(seq);
    sig.attach_request_lease(seq, Box::new(lease), true, false);

    // 仅写出响应头与部分 body 并 flush，且 body 未结束：租约必须继续持有。
    sig.on_wire_write_bytes(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhe");
    sig.on_wire_flush_complete();
    assert_eq!(tracker.active_leases(), 1);
    assert!(sig.should_hold_next_head());

    // 写出余下字节但尚未 flush，即使 mark_body_finished 也仍须等待下一次 flush。
    sig.on_wire_write_bytes(b"llo");
    assert!(sig.mark_body_finished(seq));
    assert_eq!(tracker.active_leases(), 1);
    sig.on_wire_flush_complete();
    assert_eq!(tracker.active_leases(), 0);
    assert!(!sig.should_hold_next_head());

    // 2. 显式 Content-Length 末字节已写出且已 flush 时，mark_body_finished 立即释放租约与序号，绝不挂等二次 flush。
    let lease2 = tracker.try_acquire().expect("acquire lease 2");
    let seq2 = sig.alloc_seq();
    sig.mark_emitted(seq2);
    sig.attach_request_lease(seq2, Box::new(lease2), true, false);
    sig.on_wire_write_bytes(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello");
    sig.on_wire_flush_complete();
    assert_eq!(tracker.active_leases(), 1);
    assert!(sig.mark_body_finished(seq2));
    assert_eq!(
        tracker.active_leases(),
        0,
        "mark_body_finished must release lease immediately when fixed-length response was already flushed"
    );
    assert!(!sig.should_hold_next_head());

    // 3. chunked 响应前一块已 flush 但尚未写出 `0\r\n\r\n` 终结块：mark_body_finished 绝不可提前释租！
    let lease3 = tracker.try_acquire().expect("acquire lease 3");
    let seq3 = sig.alloc_seq();
    sig.mark_emitted(seq3);
    sig.attach_request_lease(seq3, Box::new(lease3), true, false);
    sig.on_wire_write_bytes(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n");
    sig.on_wire_flush_complete();
    assert!(sig.mark_body_finished(seq3));
    assert_eq!(
        tracker.active_leases(),
        1,
        "chunked response must retain lease until 0\\r\\n\\r\\n terminator is written and flushed"
    );
    sig.on_wire_write_bytes(b"0\r\n\r\n");
    assert_eq!(tracker.active_leases(), 1);
    sig.on_wire_flush_complete();
    assert_eq!(tracker.active_leases(), 0);
    assert!(!sig.should_hold_next_head());

    // 4. 写错误分支在响应体尚未析构时绝不提前释放租约，直到响应体结束或连接析构才释放。
    let lease4 = tracker.try_acquire().expect("acquire lease 4");
    let seq4 = sig.alloc_seq();
    sig.mark_emitted(seq4);
    sig.attach_request_lease(seq4, Box::new(lease4), true, false);
    sig.on_wire_write_bytes(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
    sig.mark_wire_write_failed();
    assert_eq!(
        tracker.active_leases(),
        1,
        "write error must not release lease before response body finishes dropping"
    );
    sig.abort_request_lease(seq4);
    assert_eq!(tracker.active_leases(), 0);

    // 3. 真实 TCP 端到端验证：显式 Content-Length 流在发完精确字节后异步关闭通道，keep-alive 不断连下 v1 优雅归零。
    let audit = Arc::new(InMemoryAuditSink::new());
    let (body_tx, body_rx) = mpsc::channel::<Result<Bytes, Infallible>>(2);
    let rx_slot = Arc::new(std::sync::Mutex::new(Some(body_rx)));
    let v1_builder = KastronApp::builder().route(
        RouteSpec::get("fixed.cl", "/fixed", AccessPolicy::Public),
        move || {
            let rx_slot = Arc::clone(&rx_slot);
            async move {
                let rx = rx_slot.lock().unwrap().take().expect("single call");
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, "5")
                    .body(Body::new(ChannelBody { rx }))
                    .unwrap()
            }
        },
    );

    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(v1_builder),
        audit,
        ReloadConfig::new().with_drain_timeout(Duration::from_secs(2)),
    )
    .await
    .expect("bootstrap");
    let v1_snap = publisher.current_snapshot();

    let server =
        KastronServer::bind_reloadable("127.0.0.1:0".parse().unwrap(), publisher.service())
            .await
            .expect("bind");
    let addr = server.local_addr().unwrap();
    let (sd_tx, sd_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .drain_timeout(Duration::from_secs(2))
            .run_with_graceful_shutdown(async move {
                let _ = sd_rx.await;
            })
            .await
            .expect("server exit");
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"GET /fixed HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();

    // 先发送精确 5 字节让 Hyper 写出并 flush，再关闭通道让 poll_frame 返回 None。
    body_tx
        .send(Ok(Bytes::from_static(b"hello")))
        .await
        .unwrap();
    let mut received = Vec::new();
    let mut buf = [0u8; 256];
    while !received.ends_with(b"hello") {
        let n = client.read(&mut buf).await.unwrap();
        assert!(n > 0);
        received.extend_from_slice(&buf[..n]);
    }
    drop(body_tx);

    // 保持 keep-alive 客户端打开不断连，热发布 v2：v1 租约必须干净归零（Clean）。
    let h2 = publisher
        .publish(SnapshotCandidate::new(KastronApp::builder()))
        .await
        .expect("publish v2");
    let drain = h2.wait_drain().await;
    assert_eq!(drain.outcome, DrainOutcome::Clean);
    assert_eq!(v1_snap.active_leases(), 0);

    drop(client);
    let _ = sd_tx.send(());
    server_task.await.unwrap();
    let _ = publisher.shutdown().await;
}
