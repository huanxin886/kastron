//! M2 真实 TCP 加固集成测试：
//! - H1: 真实 TCP `101 Switching Protocols` 升级租约延续、强排空强制中止 I/O 与防 0→1 复活；
//! - H2: 真实 TCP 写缓冲饱和背压强排空中断 + 宽限期后未收敛租约绝不提前停机旧模块并延迟回收；
//! - H10: 热发布跨多代快照共享全局 `max_concurrency` 上限不叠加；
//! - H3: `publish()` future 在初始化/探活/审计阻塞时被 drop 仍完成回滚、并发 `shutdown()` 共享真实终态、
//!   以及 `KastronServer` 优雅停机与 `publisher.shutdown()` 的独立边界。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};

use crate::common::send_simple;
use crate::m2::{
    BarrierAuditSink, ChannelStreamBody, LifecycleTrace, NotifyShutdownModule,
    RunningReloadableServer, TraceModule, versioned_builder,
};
use kastron::{
    AccessPolicy, ApiOk, DrainOutcome, InMemoryAuditSink, KastronApp, KastronError, ReloadConfig,
    RouteSpec, ServiceKey, SnapshotCandidate, SnapshotPublisher, SnapshotVersion,
};

const SVC_MOD_A: &[ServiceKey] = &[ServiceKey::named("h3.svc.a")];
const SVC_MOD_B: &[ServiceKey] = &[ServiceKey::named("h3.svc.b")];

#[tokio::test]
async fn tcp_101_upgrade_retains_lease_aborts_on_force_drain_and_prevents_resurrection() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let upgrade_ready = Arc::new(Notify::new());
    let upgrade_aborted = Arc::new(AtomicBool::new(false));
    let v1_shutdown_flag = Arc::new(AtomicBool::new(false));
    let v1_shutdown_notify = Arc::new(Notify::new());

    let ready_c = Arc::clone(&upgrade_ready);
    let aborted_c = Arc::clone(&upgrade_aborted);
    let v1_builder = versioned_builder("v1-ws", false).route(
        RouteSpec::get("ws.upgrade", "/ws", AccessPolicy::public()),
        move |mut req: axum::extract::Request| {
            let ready_c = Arc::clone(&ready_c);
            let aborted_c = Arc::clone(&aborted_c);
            async move {
                let on_upgrade = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    if let Ok(upgraded) = on_upgrade.await {
                        let mut io = TokioIo::new(upgraded);
                        ready_c.notify_one();
                        let mut buf = [0u8; 64];
                        if io.read(&mut buf).await.is_err() {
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

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(v1_builder)
                .with_module(NotifyShutdownModule {
                    name: "v1-upgrade-mod",
                    shutdown_flag: Arc::clone(&v1_shutdown_flag),
                    shutdown_notify: Arc::clone(&v1_shutdown_notify),
                })
                .with_reason("bootstrap v1 upgrade"),
            audit,
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_millis(180))
                .with_force_cancel_grace(Duration::from_millis(450)),
        )
        .await
        .expect("bootstrap v1"),
    );
    let v1_snap = publisher.current_snapshot();
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    // 1. 真实 TCP 发起 101 Switching Protocols 升级并保持连接存活。
    let mut client = TcpStream::connect(server.addr)
        .await
        .expect("connect upgrade client");
    client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: kastron-proto\r\n\r\n",
        )
        .await
        .expect("write upgrade request");
    client.flush().await.expect("flush upgrade request");

    let mut head_buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut head_buf))
        .await
        .expect("timeout waiting for 101")
        .expect("read 101 response");
    let head_str = String::from_utf8_lossy(&head_buf[..n]);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got {head_str}"
    );
    tokio::time::timeout(Duration::from_secs(2), upgrade_ready.notified())
        .await
        .expect("upgrade task must become ready");

    // 升级空响应头已写回后，底层升级 I/O 仍必须持有 v1 租约。
    assert_eq!(v1_snap.active_leases(), 1);
    assert!(!v1_shutdown_flag.load(Ordering::Acquire));

    // 2. 热切 v2：升级连接存活期间 v1 租约保持 > 0 且 v1 模块未停机，同时 v2 立即响应新流量。
    let h2 = publisher
        .publish(SnapshotCandidate::new(versioned_builder(
            "v2-after-ws",
            false,
        )))
        .await
        .expect("publish v2");
    assert_eq!(h2.version, SnapshotVersion::new(2));
    assert!(v1_snap.is_draining());
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v2-after-ws"
    );
    assert_eq!(
        v1_snap.active_leases(),
        1,
        "v1 lease must stay > 0 while upgraded connection is still alive in drain window"
    );
    assert!(
        !v1_shutdown_flag.load(Ordering::Acquire),
        "v1 module must NOT shut down while upgraded connection holds v1 lease"
    );

    // 3. 强排空触发：底层升级 I/O 被强制中止，租约归零，v1 模块安全停机。
    let drain = tokio::time::timeout(Duration::from_secs(3), h2.wait_drain())
        .await
        .expect("forced drain after 101 upgrade must finish");
    assert_eq!(
        drain.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        }
    );
    assert!(!drain.module_shutdown_deferred);
    assert!(v1_snap.is_force_cancelled());
    assert_eq!(v1_snap.active_leases(), 0);
    assert!(
        upgrade_aborted.load(Ordering::Acquire),
        "force drain must abort underlying upgraded I/O"
    );
    assert!(
        v1_shutdown_flag.load(Ordering::Acquire),
        "v1 module must shut down once upgraded lease returns to 0"
    );

    // 4. 绝无 0->1 复活竞态：归零后的退役快照拒绝任何新探活或租约签发。
    let probe_req = Request::builder()
        .uri("/version")
        .header(header::HOST, "localhost")
        .body(Body::empty())
        .expect("build probe req");
    assert!(
        v1_snap.probe_request(probe_req).await.is_none(),
        "retired v1 snapshot must reject probe_request after drain"
    );
    assert_eq!(
        v1_snap.active_leases(),
        0,
        "retired v1 snapshot lease count must never resurrect from 0 to 1"
    );

    drop(client);
    let final_drain = server.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
}

#[tokio::test]
async fn tcp_write_backpressure_aborts_on_force_drain_and_unconverged_defers_module_shutdown() {
    // 部分 1：真实 TCP 客户端停止读取致服务端写缓冲饱和进入 Pending，强排空必须从写路径直接中止连接而非卡死。
    let audit = Arc::new(InMemoryAuditSink::new());
    let flooded_chunks = Arc::new(AtomicUsize::new(0));
    let write_stalled_notify = Arc::new(Notify::new());
    let write_stalled_flag = Arc::new(AtomicBool::new(false));
    let v1_mod_shutdown = Arc::new(AtomicBool::new(false));
    let v1_mod_notify = Arc::new(Notify::new());
    let flooded_c = Arc::clone(&flooded_chunks);
    let stalled_n = Arc::clone(&write_stalled_notify);
    let stalled_f = Arc::clone(&write_stalled_flag);

    let v1_builder = KastronApp::builder()
        .stream_idle_timeout(Duration::from_secs(10))
        .route(
            RouteSpec::get("meta.version", "/version", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "label": "v1-flood" })) },
        )
        .route(
            RouteSpec::get("stream.flood", "/flood", AccessPolicy::public()),
            move || {
                let flooded_c = Arc::clone(&flooded_c);
                let stalled_n = Arc::clone(&stalled_n);
                let stalled_f = Arc::clone(&stalled_f);
                async move {
                    let (tx, rx) = mpsc::channel::<Bytes>(4);
                    tokio::spawn(async move {
                        let chunk = Bytes::from(vec![b'X'; 64 * 1024]);
                        for _ in 0..4096 {
                            let send_fut = tx.send(chunk.clone());
                            tokio::pin!(send_fut);
                            match tokio::time::timeout(Duration::from_millis(40), &mut send_fut)
                                .await
                            {
                                Ok(Ok(())) => {
                                    flooded_c.fetch_add(1, Ordering::AcqRel);
                                }
                                Ok(Err(_)) => break,
                                Err(_) => {
                                    // 发送通道与底层 TCP 写缓冲已真实饱和进入 Pending，通知主测试发起热切。
                                    stalled_f.store(true, Ordering::Release);
                                    stalled_n.notify_waiters();
                                    if send_fut.await.is_err() {
                                        break;
                                    }
                                    flooded_c.fetch_add(1, Ordering::AcqRel);
                                }
                            }
                        }
                    });
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::new(ChannelStreamBody::new(rx)))
                        .expect("build flood response")
                }
            },
        );

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(v1_builder).with_module(NotifyShutdownModule {
                name: "v1-flood-mod",
                shutdown_flag: Arc::clone(&v1_mod_shutdown),
                shutdown_notify: Arc::clone(&v1_mod_notify),
            }),
            audit,
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_millis(120))
                .with_force_cancel_grace(Duration::from_millis(500)),
        )
        .await
        .expect("bootstrap v1 flood"),
    );
    let v1_snap = publisher.current_snapshot();
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    let mut stalled_client = TcpStream::connect(server.addr)
        .await
        .expect("connect flood client");
    stalled_client
        .write_all(b"GET /flood HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write flood request");
    stalled_client.flush().await.expect("flush flood request");

    // 仅读 16 字节响应头后彻底停止读取，等待底层 TCP 发送缓冲真实饱和并阻塞进入 Pending。
    let mut prefix = [0u8; 16];
    stalled_client
        .read_exact(&mut prefix)
        .await
        .expect("read status prefix");
    assert!(prefix.starts_with(b"HTTP/1.1 200"));
    tokio::time::timeout(Duration::from_secs(4), async {
        while !write_stalled_flag.load(Ordering::Acquire) {
            write_stalled_notify.notified().await;
        }
    })
    .await
    .expect("server TCP send buffer must saturate and enter real Pending backpressure");
    assert!(
        flooded_chunks.load(Ordering::Acquire) >= 4,
        "at least channel capacity chunks must have been pushed before stall"
    );
    assert_eq!(v1_snap.active_leases(), 1);

    let v2_builder = KastronApp::builder()
        .stream_idle_timeout(Duration::from_secs(10))
        .route(
            RouteSpec::get("meta.version", "/version", AccessPolicy::public()),
            || async { ApiOk::new(json!({ "label": "v2-healthy" })) },
        );
    let h2 = publisher
        .publish(SnapshotCandidate::new(v2_builder))
        .await
        .expect("publish v2 under write backpressure");

    let drain = tokio::time::timeout(Duration::from_secs(3), h2.wait_drain())
        .await
        .expect("write-backpressured connection must abort promptly via wire cancel");
    assert_eq!(
        drain.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        }
    );
    assert!(!drain.module_shutdown_deferred);
    assert_eq!(v1_snap.active_leases(), 0);
    assert!(v1_mod_shutdown.load(Ordering::Acquire));
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v2-healthy"
    );

    drop(stalled_client);
    let _ = server.shutdown().await;

    // 部分 2：宽限期后仍有未收敛残余租约 -> 绝不提前停机旧模块，报告 TimedOutUnconverged，并在延迟释放后停机。
    let deferred_flag = Arc::new(AtomicBool::new(false));
    let deferred_notify = Arc::new(Notify::new());
    let pub2 = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(versioned_builder("v1-unconverged", false)).with_module(
            NotifyShutdownModule {
                name: "deferred-v1-mod",
                shutdown_flag: Arc::clone(&deferred_flag),
                shutdown_notify: Arc::clone(&deferred_notify),
            },
        ),
        Arc::new(InMemoryAuditSink::new()),
        ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(50))
            .with_force_cancel_grace(Duration::from_millis(60)),
    )
    .await
    .expect("bootstrap pub2");
    let snap1 = pub2.current_snapshot();

    // 通过受控探活持有未消费响应体（持有一份活跃快照租约），故意跨过排空宽限期不释放。
    let held_resp = snap1
        .probe_request(
            Request::builder()
                .uri("/version")
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .expect("build probe req"),
        )
        .await
        .expect("active snapshot probe must succeed");
    assert_eq!(snap1.active_leases(), 1);

    let h_unconv = pub2
        .publish(SnapshotCandidate::new(versioned_builder("v2-clean", false)))
        .await
        .expect("publish v2");
    let report = tokio::time::timeout(Duration::from_secs(2), h_unconv.wait_drain())
        .await
        .expect("unconverged drain report must return after grace");
    assert_eq!(
        report.outcome,
        DrainOutcome::TimedOutUnconverged {
            active_at_timeout: 1,
            remaining_after_grace: 1,
        }
    );
    assert!(report.module_shutdown_deferred);
    assert!(
        !deferred_flag.load(Ordering::Acquire),
        "module on_shutdown MUST NOT execute while unconverged leases > 0"
    );

    // 延迟释放残余租约后，延迟回收任务立即触发模块停机。
    let notified = deferred_notify.notified();
    drop(held_resp);
    tokio::time::timeout(Duration::from_secs(2), notified)
        .await
        .expect("deferred module shutdown must fire once residual leases reach 0");
    assert!(deferred_flag.load(Ordering::Acquire));
    assert_eq!(snap1.active_leases(), 0);
    assert_eq!(pub2.shutdown().await.outcome, DrainOutcome::Clean);
}

#[tokio::test]
async fn hot_reload_enforces_global_max_concurrency_across_snapshots() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));

    let v1_entered = Arc::new(Notify::new());
    let v1_release_one = Arc::new(Notify::new());
    let v1_entered_count = Arc::new(AtomicUsize::new(0));

    let v1_in = Arc::clone(&in_flight);
    let v1_peak = Arc::clone(&peak_in_flight);
    let v1_ent = Arc::clone(&v1_entered);
    let v1_cnt = Arc::clone(&v1_entered_count);
    let v1_rel = Arc::clone(&v1_release_one);

    let v1_builder = KastronApp::builder()
        .max_concurrency(2)
        .max_wait_queue(0)
        .route(
            RouteSpec::get("v1.slow", "/slow", AccessPolicy::public()),
            move || {
                let in_f = Arc::clone(&v1_in);
                let peak = Arc::clone(&v1_peak);
                let ent = Arc::clone(&v1_ent);
                let cnt = Arc::clone(&v1_cnt);
                let rel = Arc::clone(&v1_rel);
                async move {
                    let cur = in_f.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(cur, Ordering::AcqRel);
                    cnt.fetch_add(1, Ordering::AcqRel);
                    ent.notify_waiters();
                    rel.notified().await;
                    in_f.fetch_sub(1, Ordering::AcqRel);
                    ApiOk::new(json!({ "version": "v1" }))
                }
            },
        );

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(v1_builder),
            audit,
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_secs(2))
                .with_module_shutdown_timeout(Duration::from_millis(500)),
        )
        .await
        .expect("bootstrap v1"),
    );
    assert_eq!(publisher.available_concurrency_permits(), 2);
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    // 1. 占满 v1 全部 2 个全局并发许可。
    let addr = server.addr;
    let req1 = tokio::spawn(async move { send_simple(addr, "GET", "/slow").await });
    let req2 = tokio::spawn(async move { send_simple(addr, "GET", "/slow").await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while v1_entered_count.load(Ordering::Acquire) < 2 {
            v1_entered.notified().await;
        }
    })
    .await
    .expect("both v1 requests must enter handler");
    assert_eq!(publisher.available_concurrency_permits(), 0);

    // 2. 热切 v2（同样配置 max_concurrency=2, max_wait_queue=0）：v2 绝不能额外叠加 2 个并发预算！
    let v2_entered = Arc::new(Notify::new());
    let v2_release = Arc::new(Notify::new());
    let v2_in = Arc::clone(&in_flight);
    let v2_peak = Arc::clone(&peak_in_flight);
    let v2_ent = Arc::clone(&v2_entered);
    let v2_rel = Arc::clone(&v2_release);

    let v2_builder = KastronApp::builder()
        .max_concurrency(2)
        .max_wait_queue(0)
        .route(
            RouteSpec::get("v2.fast", "/fast", AccessPolicy::public()),
            move || {
                let in_f = Arc::clone(&v2_in);
                let peak = Arc::clone(&v2_peak);
                let ent = Arc::clone(&v2_ent);
                let rel = Arc::clone(&v2_rel);
                async move {
                    let cur = in_f.fetch_add(1, Ordering::AcqRel) + 1;
                    peak.fetch_max(cur, Ordering::AcqRel);
                    ent.notify_one();
                    rel.notified().await;
                    in_f.fetch_sub(1, Ordering::AcqRel);
                    ApiOk::new(json!({ "version": "v2" }))
                }
            },
        );
    let h2 = publisher
        .publish(SnapshotCandidate::new(v2_builder))
        .await
        .expect("publish v2 while v1 holds global permits");

    // 2 个 v1 请求在途时，打向 v2 的第 3 个真实 TCP 请求必须立刻被全局限额拒为 503。
    let overloaded_resp = send_simple(addr, "GET", "/fast").await;
    assert_eq!(
        overloaded_resp.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "v2 must share global max_concurrency=2 with in-flight v1 requests"
    );
    assert_eq!(publisher.available_concurrency_permits(), 0);

    // 3. 仅释放 1 个 v1 请求：腾出 1 个全局许可后，恰好 1 个 v2 请求可进入，再发 1 个 v2 仍被拒为 503。
    v1_release_one.notify_one();
    tokio::time::timeout(Duration::from_secs(2), async {
        while publisher.available_concurrency_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("one global permit must return after first v1 finishes");

    let v2_req_a = tokio::spawn(async move { send_simple(addr, "GET", "/fast").await });
    tokio::time::timeout(Duration::from_secs(2), v2_entered.notified())
        .await
        .expect("first v2 request must acquire the freed global permit");
    assert_eq!(publisher.available_concurrency_permits(), 0);

    let overloaded_mixed = send_simple(addr, "GET", "/fast").await;
    assert_eq!(
        overloaded_mixed.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "1 v1 + 1 v2 in-flight must still saturate global max_concurrency=2"
    );

    // 4. 全部放行，验证跨多代峰值并发严格 <= 2 且许可与排空全部干净收敛。
    v1_release_one.notify_waiters();
    v2_release.notify_waiters();

    assert_eq!(req1.await.expect("req1 join").status, StatusCode::OK);
    assert_eq!(req2.await.expect("req2 join").status, StatusCode::OK);
    let v2_a_resp = v2_req_a.await.expect("v2_req_a join");
    assert_eq!(v2_a_resp.status, StatusCode::OK);
    assert_eq!(v2_a_resp.json()["version"], "v2");

    assert!(
        peak_in_flight.load(Ordering::Acquire) <= 2,
        "peak concurrent handlers across v1+v2 must never exceed global max_concurrency=2, got {}",
        peak_in_flight.load(Ordering::Acquire)
    );
    assert_eq!(h2.wait_drain().await.outcome, DrainOutcome::Clean);
    assert_eq!(publisher.available_concurrency_permits(), 2);

    let final_drain = server.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
}

#[tokio::test]
async fn publish_cancellation_safety_concurrent_shutdown_and_server_boundary() {
    let audit = Arc::new(BarrierAuditSink::new());
    let v1_trace = LifecycleTrace::new();
    let v1_mod_shutdown = Arc::new(AtomicBool::new(false));
    let v1_mod_notify = Arc::new(Notify::new());

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(versioned_builder("v1-base", false))
                .with_module(
                    TraceModule::new("v1-core", v1_trace.clone())
                        .provides(SVC_MOD_A)
                        .with_bg_task(),
                )
                .with_module(NotifyShutdownModule {
                    name: "v1-guard",
                    shutdown_flag: Arc::clone(&v1_mod_shutdown),
                    shutdown_notify: Arc::clone(&v1_mod_notify),
                }),
            audit.clone(),
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_millis(300))
                .with_module_shutdown_timeout(Duration::from_millis(400)),
        )
        .await
        .expect("bootstrap v1"),
    );

    // A1. 在候选 `on_init` 阻塞期间 drop `publish()` future：后台事务仍须回滚并清理已初始化的 mod_a。
    {
        let trace = LifecycleTrace::new();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let cand = SnapshotCandidate::new(versioned_builder("v2-cancel-init", false))
            .with_module(
                TraceModule::new("init_a", trace.clone())
                    .provides(SVC_MOD_A)
                    .with_bg_task(),
            )
            .with_module(
                TraceModule::new("init_b", trace.clone())
                    .provides(SVC_MOD_B)
                    .requires(SVC_MOD_A)
                    .with_init_gate(Arc::clone(&entered), Arc::clone(&release))
                    .fail_init(),
            );
        let mut fut = Box::pin(publisher.publish(cand));
        tokio::select! {
            _ = &mut fut => panic!("publish should still be blocked in on_init"),
            _ = entered.notified() => {}
        }
        drop(fut);

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snap = trace.snapshot();
                if snap.iter().any(|e| e == "shutdown:init_a")
                    && snap.iter().any(|e| e == "bg-stopped:init_a")
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropped publish future during on_init must still roll back init_a");
        assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    }

    // A2. 在候选 `probe` 阻塞期间 drop `publish()` future：后台事务仍须按逆序清理 [probe_b, probe_a]。
    {
        let trace = LifecycleTrace::new();
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let pe = Arc::clone(&entered);
        let pr = Arc::clone(&release);
        let cand = SnapshotCandidate::new(versioned_builder("v2-cancel-probe", false))
            .with_module(TraceModule::new("probe_a", trace.clone()).provides(SVC_MOD_A))
            .with_module(
                TraceModule::new("probe_b", trace.clone())
                    .provides(SVC_MOD_B)
                    .requires(SVC_MOD_A),
            )
            .with_probe(move |_snap| {
                let pe = Arc::clone(&pe);
                let pr = Arc::clone(&pr);
                Box::pin(async move {
                    pe.notify_one();
                    pr.notified().await;
                    Err(KastronError::service_unavailable("probe failed after drop"))
                })
            });
        let mut fut = Box::pin(publisher.publish(cand));
        tokio::select! {
            _ = &mut fut => panic!("publish should still be blocked in probe"),
            _ = entered.notified() => {}
        }
        drop(fut);

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let shutdowns: Vec<String> = trace
                    .snapshot()
                    .into_iter()
                    .filter(|e| e.starts_with("shutdown:"))
                    .collect();
                if shutdowns == vec!["shutdown:probe_b", "shutdown:probe_a"] {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropped publish future during probe must still shut down candidate modules");
        assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    }

    // A3. 在审计落盘阻塞期间 drop `publish()` future（随后审计报错）：后台事务仍须按逆序清理 [audit_b, audit_a]。
    {
        let trace = LifecycleTrace::new();
        let (entered, release) = audit.arm_next_barrier(Some("audit error after drop"));
        let cand = SnapshotCandidate::new(versioned_builder("v2-cancel-audit", false))
            .with_module(TraceModule::new("audit_a", trace.clone()).provides(SVC_MOD_A))
            .with_module(
                TraceModule::new("audit_b", trace.clone())
                    .provides(SVC_MOD_B)
                    .requires(SVC_MOD_A),
            );
        let mut fut = Box::pin(publisher.publish(cand));
        tokio::select! {
            _ = &mut fut => panic!("publish should still be blocked in audit append"),
            _ = entered.notified() => {}
        }
        drop(fut);

        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let shutdowns: Vec<String> = trace
                    .snapshot()
                    .into_iter()
                    .filter(|e| e.starts_with("shutdown:"))
                    .collect();
                if shutdowns == vec!["shutdown:audit_b", "shutdown:audit_a"] {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropped publish future during audit must still roll back candidate modules");
        assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    }

    // B. 验证 `KastronServer` 优雅停机与 `publisher.shutdown()` 的独立边界：
    //    仅关闭 TCP server 必须干净退出监听，但绝不提前停机 publisher 活跃快照模块与后台任务。
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v1-base"
    );
    let server_res = server.shutdown_server_only().await;
    assert!(
        server_res.is_ok(),
        "KastronServer graceful shutdown must succeed: {server_res:?}"
    );
    assert!(
        !v1_mod_shutdown.load(Ordering::Acquire),
        "KastronServer shutdown must not stop publisher modules"
    );
    assert_eq!(publisher.current_snapshot().active_task_count(), 1);

    // C. 并发调用 `publisher.shutdown()`：先真实 poll 一次确保命令入队再中途 drop，再验证并发调用共享真实终态报告。
    {
        let dropped_sd = publisher.shutdown();
        tokio::pin!(dropped_sd);
        tokio::select! {
            biased;
            _ = &mut dropped_sd => {}
            _ = tokio::task::yield_now() => {}
        }
    }

    let (p1, p2, p3) = (
        Arc::clone(&publisher),
        Arc::clone(&publisher),
        Arc::clone(&publisher),
    );
    let (r1, r2, r3) = tokio::join!(p1.shutdown(), p2.shutdown(), p3.shutdown());
    let r4 = publisher.shutdown().await;

    for report in [&r1, &r2, &r3, &r4] {
        assert_eq!(report.retired_version, SnapshotVersion::new(1));
        assert_eq!(report.outcome, DrainOutcome::Clean);
        assert_eq!(
            report.module_shutdown.shutdown_order,
            vec!["v1-guard".to_owned(), "v1-core".to_owned()]
        );
        assert_eq!(report.module_shutdown.task_report.completed_cleanly, 1);
    }
    assert!(v1_mod_shutdown.load(Ordering::Acquire));
    assert_eq!(publisher.current_snapshot().active_task_count(), 0);
}
