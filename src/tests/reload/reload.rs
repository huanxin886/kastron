use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::StatusCode;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use serde_json::json;
use tokio::sync::mpsc;
use tower::ServiceExt;

use crate::tests::req_builder;
use crate::{
    AccessPolicy, ApiOk, AuditOperation, AuditOutcome, BuildError, DrainOutcome, InMemoryAuditSink,
    KastronApp, KastronAppBuilder, KastronError, KastronModule, KastronServer, ModuleContext,
    ModuleFuture, ReloadConfig, ReloadError, ResponseBodyError, RouteSpec, SnapshotCandidate,
    SnapshotPublisher, SnapshotVersion, StreamCancelGuard,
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

struct VersionedModule {
    name: &'static str,
    tag: String,
    events: Arc<Mutex<Vec<String>>>,
}

impl VersionedModule {
    fn new(name: &'static str, tag: impl Into<String>, events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            name,
            tag: tag.into(),
            events,
        }
    }
}

impl KastronModule for VersionedModule {
    fn name(&self) -> &'static str {
        self.name
    }

    fn register_routes(&self, builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
        let tag = self.tag.clone();
        builder.route(
            RouteSpec::get("version.info", "/version", AccessPolicy::Public),
            move || {
                let tag = tag.clone();
                async move { ApiOk::new(json!({ "tag": tag })) }
            },
        )
    }

    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let label = format!("init:{}:v{}", self.name, ctx.snapshot_version());
        Box::pin(async move {
            self.events.lock().unwrap().push(label);
            Ok(())
        })
    }

    fn on_shutdown<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let label = format!("shutdown:{}:v{}", self.name, ctx.snapshot_version());
        Box::pin(async move {
            self.events.lock().unwrap().push(label);
            Ok(())
        })
    }
}

async fn read_json_body<B>(res: Response<B>) -> serde_json::Value
where
    B: HttpBody<Data = Bytes>,
    B::Error: std::fmt::Debug,
{
    let collected = res.into_body().collect().await.expect("collect body");
    serde_json::from_slice(&collected.to_bytes()).expect("valid json")
}

#[tokio::test]
async fn audit_failure_rejects_publish_rolls_back_candidate_and_preserves_old_snapshot() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let events = Arc::new(Mutex::new(Vec::new()));

    let v1 = SnapshotCandidate::new(KastronApp::builder()).with_module(VersionedModule::new(
        "core",
        "v1",
        Arc::clone(&events),
    ));
    let publisher = SnapshotPublisher::bootstrap(v1, audit.clone(), ReloadConfig::default())
        .await
        .expect("bootstrap v1");
    let svc = publisher.service();

    // 注入审计故障，尝试发布 v2：必须拒绝提交并逆序清理 v2 模块。
    audit.inject_next_failure("audit disk IO error");
    let v2 = SnapshotCandidate::new(KastronApp::builder()).with_module(VersionedModule::new(
        "core",
        "v2",
        Arc::clone(&events),
    ));
    let err = publisher
        .publish(v2)
        .await
        .expect_err("audit failure must reject publish");
    assert!(matches!(
        err,
        ReloadError::AuditFailed {
            version: SnapshotVersion(2),
            ..
        }
    ));

    // 旧快照 v1 保持活跃且无损提供服务。
    assert_eq!(publisher.current_version(), SnapshotVersion(1));
    let res = svc
        .clone()
        .oneshot(req_builder().uri("/version").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(read_json_body(res).await["tag"], "v1");

    // 确认候选 v2 执行过 init 并立即被 shutdown 清理，而 v1 未被 shutdown。
    assert_eq!(
        *events.lock().unwrap(),
        vec!["init:core:v1", "init:core:v2", "shutdown:core:v2"]
    );
}

#[tokio::test]
async fn route_conflict_and_probe_failure_reject_candidate_without_harming_active_snapshot() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let events = Arc::new(Mutex::new(Vec::new()));

    let v1 = SnapshotCandidate::new(KastronApp::builder()).with_module(VersionedModule::new(
        "core",
        "v1",
        Arc::clone(&events),
    ));
    let publisher = SnapshotPublisher::bootstrap(v1, audit.clone(), ReloadConfig::default())
        .await
        .expect("bootstrap v1");
    let svc = publisher.service();

    // 1. 候选路由冲突 / 缺失鉴权验证器：在阶段 1 静态预检即拦截，绝不调用候选模块 on_init。
    let bad_route_builder = KastronApp::builder().route(
        RouteSpec::get(
            "protected.no_verifier",
            "/secret",
            AccessPolicy::Protected("missing_scheme".into()),
        ),
        || async { ApiOk::new(json!({ "ok": true })) },
    );
    let bad_candidate = SnapshotCandidate::new(bad_route_builder).with_module(
        VersionedModule::new("never_inited", "bad", Arc::clone(&events)),
    );
    let err = publisher
        .publish(bad_candidate)
        .await
        .expect_err("missing verifier must reject candidate");
    assert!(matches!(
        err,
        ReloadError::Build(BuildError::MissingAuthVerifier { .. })
    ));
    assert_eq!(*events.lock().unwrap(), vec!["init:core:v1"]);

    // 2. 候选探活失败：已初始化的候选模块被逆序清理，旧快照继续无损服务。
    let probe_fail_candidate = SnapshotCandidate::new(KastronApp::builder())
        .with_module(VersionedModule::new(
            "core",
            "v2-unhealthy",
            Arc::clone(&events),
        ))
        .with_probe(|_snap| {
            Box::pin(async { Err(KastronError::service_unavailable("not ready")) })
        });
    let err = publisher
        .publish(probe_fail_candidate)
        .await
        .expect_err("failed probe must reject candidate");
    assert!(matches!(
        err,
        ReloadError::ProbeFailed {
            version: SnapshotVersion(2),
            ..
        }
    ));
    assert_eq!(publisher.current_version(), SnapshotVersion(1));
    assert_eq!(
        *events.lock().unwrap(),
        vec!["init:core:v1", "init:core:v2", "shutdown:core:v2"]
    );

    let res = svc
        .oneshot(req_builder().uri("/version").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(read_json_body(res).await["tag"], "v1");
}

#[tokio::test]
async fn concurrent_publishers_serialize_strictly_without_losing_updates() {
    let audit = Arc::new(InMemoryAuditSink::new());
    audit.set_write_delay(Some(Duration::from_millis(8)));
    let events = Arc::new(Mutex::new(Vec::new()));

    let v1 = SnapshotCandidate::new(KastronApp::builder()).with_module(VersionedModule::new(
        "core",
        "v1",
        Arc::clone(&events),
    ));
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(v1, audit.clone(), ReloadConfig::default())
            .await
            .expect("bootstrap v1"),
    );

    let mut tasks = Vec::new();
    for i in 0..6usize {
        let p = Arc::clone(&publisher);
        let ev = Arc::clone(&events);
        tasks.push(tokio::spawn(async move {
            let candidate = SnapshotCandidate::new(KastronApp::builder())
                .with_module(VersionedModule::new("core", format!("rel-{i}"), ev))
                .with_reason(format!("release-{i}"));
            p.publish(candidate).await.expect("serialized publish ok")
        }));
    }

    let mut versions = Vec::new();
    for task in tasks {
        let handle = task.await.unwrap();
        versions.push(handle.version.as_u64());
    }
    versions.sort_unstable();
    assert_eq!(versions, vec![2, 3, 4, 5, 6, 7]);
    assert_eq!(publisher.current_version(), SnapshotVersion(7));

    let _ = publisher.shutdown().await;

    let publish_events: Vec<u64> = audit
        .events()
        .into_iter()
        .filter(|e| e.operation == AuditOperation::Publish && e.outcome == AuditOutcome::Committed)
        .filter_map(|e| e.target_version)
        .collect();
    assert_eq!(publish_events, vec![1, 2, 3, 4, 5, 6, 7]);
}

#[tokio::test]
async fn slow_stream_keeps_old_snapshot_lease_alive_across_reload_and_drains_cleanly() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let events = Arc::new(Mutex::new(Vec::new()));

    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
    let rx_slot = Arc::new(Mutex::new(Some(rx)));

    let v1_builder = KastronApp::builder().route(
        RouteSpec::get("stream.slow", "/stream", AccessPolicy::Public),
        move || {
            let rx_slot = Arc::clone(&rx_slot);
            async move {
                let rx = rx_slot.lock().unwrap().take().expect("single stream call");
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::new(ChannelBody { rx }))
                    .unwrap()
            }
        },
    );
    let v1 = SnapshotCandidate::new(v1_builder).with_module(VersionedModule::new(
        "core",
        "v1",
        Arc::clone(&events),
    ));

    let publisher = SnapshotPublisher::bootstrap(
        v1,
        audit.clone(),
        ReloadConfig::new().with_drain_timeout(Duration::from_secs(2)),
    )
    .await
    .expect("bootstrap v1");
    let svc = publisher.service();
    let v1_snap = publisher.current_snapshot();

    // 启动 v1 慢流响应并读取首帧。
    let stream_res = svc
        .clone()
        .oneshot(req_builder().uri("/stream").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(stream_res.status(), StatusCode::OK);
    assert_eq!(v1_snap.active_leases(), 1);
    let mut stream_body = Box::pin(stream_res.into_body());

    tx.send(Ok(Bytes::from_static(b"chunk-1:"))).await.unwrap();
    let first = stream_body
        .frame()
        .await
        .expect("first frame")
        .expect("ok frame")
        .into_data()
        .unwrap();
    assert_eq!(first, Bytes::from_static(b"chunk-1:"));

    // 慢流仍在途时热发布 v2。
    let v2 = SnapshotCandidate::new(KastronApp::builder()).with_module(VersionedModule::new(
        "core",
        "v2",
        Arc::clone(&events),
    ));
    let handle = publisher.publish(v2).await.expect("publish v2");
    assert_eq!(handle.version, SnapshotVersion(2));
    assert!(v1_snap.is_draining());
    assert_eq!(v1_snap.active_leases(), 1);

    // 新请求立即命中 v2。
    let v2_res = svc
        .clone()
        .oneshot(req_builder().uri("/version").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(read_json_body(v2_res).await["tag"], "v2");

    // 此时 v1 尚未执行 on_shutdown（慢流租约仍存活）。
    assert!(handle.try_drain_report().is_none());

    // v1 慢流跨版本继续发送尾帧并自然结束。
    tx.send(Ok(Bytes::from_static(b"chunk-2"))).await.unwrap();
    drop(tx);
    let second = stream_body
        .frame()
        .await
        .expect("second frame")
        .expect("ok frame")
        .into_data()
        .unwrap();
    assert_eq!(second, Bytes::from_static(b"chunk-2"));
    assert!(stream_body.frame().await.is_none());

    // 慢流结束后 v1 租约归零，排空优雅完成且执行旧模块 on_shutdown。
    let drain = handle.wait_drain().await;
    assert_eq!(drain.retired_version, SnapshotVersion(1));
    assert_eq!(drain.outcome, DrainOutcome::Clean);
    assert_eq!(v1_snap.active_leases(), 0);
    assert_eq!(drain.module_shutdown.shutdown_order, vec!["core"]);
}

#[tokio::test]
async fn drain_timeout_triggers_force_cancel_aborts_slow_stream_and_reclaims_lease() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    let cancel_guard_fired = Arc::new(AtomicBool::new(false));

    let (_tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(2);
    let rx_slot = Arc::new(Mutex::new(Some(rx)));
    let guard_flag = Arc::clone(&cancel_guard_fired);

    let v1_builder = KastronApp::builder().route(
        RouteSpec::get("stream.hang", "/hang", AccessPolicy::Public),
        move || {
            let rx_slot = Arc::clone(&rx_slot);
            let guard_flag = Arc::clone(&guard_flag);
            async move {
                let rx = rx_slot.lock().unwrap().take().expect("single stream call");
                let mut res = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::new(ChannelBody { rx }))
                    .unwrap();
                StreamCancelGuard::new(move || {
                    guard_flag.store(true, Ordering::Release);
                })
                .attach_to_response(&mut res);
                res
            }
        },
    );
    let v1 = SnapshotCandidate::new(v1_builder).with_module(VersionedModule::new(
        "core",
        "v1",
        Arc::clone(&events),
    ));

    let publisher = SnapshotPublisher::bootstrap(
        v1,
        audit.clone(),
        ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(60))
            .with_force_cancel_grace(Duration::from_millis(300)),
    )
    .await
    .expect("bootstrap v1");
    let svc = publisher.service();
    let v1_snap = publisher.current_snapshot();

    let hanging_res = svc
        .clone()
        .oneshot(req_builder().uri("/hang").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(v1_snap.active_leases(), 1);
    let mut hanging_body = Box::pin(hanging_res.into_body());

    // 启动消费者持续轮询慢流，验证排空超时后立即被唤醒并收到 DrainCancelled。
    let consumer = tokio::spawn(async move { hanging_body.frame().await });
    tokio::task::yield_now().await;

    let v2 = SnapshotCandidate::new(KastronApp::builder()).with_module(VersionedModule::new(
        "core",
        "v2",
        Arc::clone(&events),
    ));
    let handle = publisher.publish(v2).await.expect("publish v2");

    let drain = handle.wait_drain().await;
    assert_eq!(drain.retired_version, SnapshotVersion(1));
    assert_eq!(
        drain.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        }
    );
    assert_eq!(v1_snap.active_leases(), 0);
    assert!(cancel_guard_fired.load(Ordering::Acquire));

    let frame_res = consumer.await.unwrap();
    let err = frame_res
        .expect("stream must yield error rather than clean EOF")
        .expect_err("stream must error on drain cancel");
    assert!(matches!(err, ResponseBodyError::DrainCancelled));
}

#[tokio::test]
async fn rollback_increments_version_monotonically_and_records_rollback_audit() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let events = Arc::new(Mutex::new(Vec::new()));

    let make_candidate = |tag: &str| {
        SnapshotCandidate::new(KastronApp::builder()).with_module(VersionedModule::new(
            "core",
            tag,
            Arc::clone(&events),
        ))
    };

    let publisher = SnapshotPublisher::bootstrap(
        make_candidate("v1-spec"),
        audit.clone(),
        ReloadConfig::default(),
    )
    .await
    .expect("bootstrap v1");
    let svc = publisher.service();

    let h2 = publisher
        .publish(make_candidate("v2-spec").with_reason("upgrade"))
        .await
        .expect("publish v2");
    assert_eq!(h2.version, SnapshotVersion(2));
    let _ = h2.wait_drain().await;

    let h3 = publisher
        .rollback_to_spec(make_candidate("v1-spec").with_reason("rollback due to regression"))
        .await
        .expect("rollback to v1 spec");
    assert_eq!(h3.previous_version, SnapshotVersion(2));
    assert_eq!(h3.version, SnapshotVersion(3));
    let _ = h3.wait_drain().await;

    let res = svc
        .oneshot(req_builder().uri("/version").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(read_json_body(res).await["tag"], "v1-spec");

    let rollback_events: Vec<_> = audit
        .events()
        .into_iter()
        .filter(|e| e.operation == AuditOperation::Rollback)
        .collect();
    assert_eq!(rollback_events.len(), 1);
    assert_eq!(rollback_events[0].target_version, Some(3));
    assert_eq!(rollback_events[0].outcome, AuditOutcome::Committed);
    assert_eq!(
        rollback_events[0].reason.as_deref(),
        Some("rollback due to regression")
    );
}

#[tokio::test]
async fn real_tcp_server_hosts_reloadable_service_across_live_version_switch() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_v1 = Arc::clone(&hits);

    let v1_builder = KastronApp::builder().route(
        RouteSpec::get("tcp.v1", "/ping", AccessPolicy::Public),
        move || {
            let hits_v1 = Arc::clone(&hits_v1);
            async move {
                let n = hits_v1.fetch_add(1, Ordering::Relaxed) + 1;
                ApiOk::new(json!({ "ver": 1, "hit": n }))
            }
        },
    );
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(v1_builder),
        audit.clone(),
        ReloadConfig::new().with_drain_timeout(Duration::from_secs(2)),
    )
    .await
    .expect("bootstrap");

    let server =
        KastronServer::bind_reloadable("127.0.0.1:0".parse().unwrap(), publisher.service())
            .await
            .expect("bind reloadable tcp server");
    let addr = server.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .drain_timeout(Duration::from_secs(2))
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("server clean shutdown");
    });

    // 建立真实 TCP HTTP/1.1 Keep-Alive 客户端连接。
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req1 = http::Request::builder()
        .uri("/ping")
        .header(http::header::HOST, "localhost")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let res1 = sender.send_request(req1).await.unwrap();
    assert_eq!(res1.status(), StatusCode::OK);
    let body1: serde_json::Value =
        serde_json::from_slice(&res1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body1["ver"], 1);

    // 同一 Keep-Alive TCP 连接保持打开期间热发布 v2。
    let v2_builder = KastronApp::builder().route(
        RouteSpec::get("tcp.v2", "/ping", AccessPolicy::Public),
        || async { ApiOk::new(json!({ "ver": 2 })) },
    );
    let handle = publisher
        .publish(
            SnapshotCandidate::new(v2_builder).with_module(VersionedModule::new(
                "tcp-mod",
                "v2",
                Arc::clone(&events),
            )),
        )
        .await
        .expect("hot publish v2");
    let drain = handle.wait_drain().await;
    assert_eq!(drain.outcome, DrainOutcome::Clean);

    // 复用同一 Keep-Alive 连接发送第二个请求，直接命中 v2！
    let req2 = http::Request::builder()
        .uri("/ping")
        .header(http::header::HOST, "localhost")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let res2 = sender.send_request(req2).await.unwrap();
    assert_eq!(res2.status(), StatusCode::OK);
    let body2: serde_json::Value =
        serde_json::from_slice(&res2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body2["ver"], 2);

    drop(sender);
    let _ = shutdown_tx.send(());
    server_task.await.unwrap();
    let final_drain = publisher.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
}
