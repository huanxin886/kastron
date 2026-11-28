use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::StatusCode;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use serde_json::json;
use tokio::sync::{Notify, mpsc};
use tower::ServiceExt;

use crate::http::body::ResponseLease;
use crate::tests::req_builder;
use crate::{
    AccessPolicy, ApiOk, DrainOutcome, InMemoryAuditSink, KastronApp, KastronAppBuilder,
    KastronModule, ModuleContext, ModuleFuture, ReloadConfig, ReloadError, RouteSpec,
    SnapshotCandidate, SnapshotLeaseTracker, SnapshotPublisher, SnapshotVersion,
};
#[cfg(feature = "auth")]
use crate::{ApiKeyRecord, ApiKeyVerifier, InMemoryApiKeyStore, X_API_KEY_HEADER};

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
async fn h3_cancelled_publish_future_still_cleans_up_candidate_and_concurrent_shutdown_shares_report()
 {
    let audit = Arc::new(InMemoryAuditSink::new());
    let init_entered = Arc::new(Notify::new());
    let release_init = Arc::new(Notify::new());
    let cand_shutdown = Arc::new(AtomicBool::new(false));

    struct SlowInitFailingCandidate {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        shutdown_flag: Arc<AtomicBool>,
    }
    impl KastronModule for SlowInitFailingCandidate {
        fn name(&self) -> &'static str {
            "slow-cand"
        }
        fn on_init<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let e = Arc::clone(&self.entered);
            let r = Arc::clone(&self.release);
            Box::pin(async move {
                e.notify_one();
                r.notified().await;
                Ok(())
            })
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let f = Arc::clone(&self.shutdown_flag);
            Box::pin(async move {
                f.store(true, Ordering::Release);
                Ok(())
            })
        }
    }

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(KastronApp::builder()),
            audit.clone(),
            ReloadConfig::default(),
        )
        .await
        .expect("bootstrap"),
    );

    // 候选探活必然失败，但调用方在 `on_init` 期间就 drop 掉 `publish()` future。
    let cand = SnapshotCandidate::new(KastronApp::builder())
        .with_module(SlowInitFailingCandidate {
            entered: Arc::clone(&init_entered),
            release: Arc::clone(&release_init),
            shutdown_flag: Arc::clone(&cand_shutdown),
        })
        .with_probe(|_snap| {
            Box::pin(async { Err(crate::KastronError::service_unavailable("probe failed")) })
        });

    let mut pub_fut = Box::pin(publisher.publish(cand));
    tokio::select! {
        _ = &mut pub_fut => panic!("publish should still be waiting on init"),
        _ = init_entered.notified() => {}
    }
    drop(pub_fut);

    // 放行 `on_init`，后台事务协程仍须走完探活失败回滚并调用候选模块 `on_shutdown`。
    release_init.notify_one();
    for _ in 0..40 {
        if cand_shutdown.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cand_shutdown.load(Ordering::Acquire),
        "dropping publish future must never skip candidate module cleanup"
    );
    assert_eq!(publisher.current_version(), SnapshotVersion(1));

    // 并发多次 `shutdown()` 共享同一真实终态报告。
    let p1 = Arc::clone(&publisher);
    let p2 = Arc::clone(&publisher);
    let (r1, r2) = tokio::join!(p1.shutdown(), p2.shutdown());
    assert_eq!(r1.retired_version, SnapshotVersion(1));
    assert_eq!(r2.retired_version, SnapshotVersion(1));
    assert_eq!(r1.outcome, DrainOutcome::Clean);
    assert_eq!(r2.outcome, DrainOutcome::Clean);
}

#[cfg(feature = "auth")]
#[tokio::test]
async fn h9_cross_store_revocation_ledger_prevents_key_resurrection_across_publish_and_rollback() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let key_id = "k_leak";
    let secret = "s_very_high_entropy_secret_0123456789";
    let raw_header = format!("{key_id}.{secret}");

    let make_candidate = || {
        let fresh_store = InMemoryApiKeyStore::new();
        fresh_store
            .insert(ApiKeyRecord::from_secret(key_id, secret))
            .unwrap();
        let verifier = ApiKeyVerifier::new("api_key", fresh_store.clone());
        let builder = KastronApp::builder()
            .auth_verifier("api_key", verifier)
            .route(
                RouteSpec::get("secret", "/secret", AccessPolicy::protected("api_key")),
                || async { ApiOk::new(json!({ "ok": true })) },
            );
        (SnapshotCandidate::new(builder), fresh_store)
    };

    let (v1_cand, v1_store) = make_candidate();
    let publisher = SnapshotPublisher::bootstrap(v1_cand, audit, ReloadConfig::default())
        .await
        .expect("bootstrap");
    let svc = publisher.service();

    let ok_res = svc
        .clone()
        .oneshot(
            req_builder()
                .uri("/secret")
                .header(X_API_KEY_HEADER, &raw_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_res.status(), StatusCode::OK);

    // 通过 publisher.revoke_api_key 写入版本外共享墓碑账本并吊销 v1 存储。
    let (existed, _seq) = publisher
        .revoke_api_key("api_key", &v1_store, key_id, Some("compromised".to_owned()))
        .await
        .expect("revoke ok");
    assert!(existed);

    // 发布携带全新 `InMemoryApiKeyStore`（内含未吊销同 key_id）的 v2 候选，仍必须 100% 返回 401！
    let (v2_cand, _v2_store) = make_candidate();
    let h2 = publisher.publish(v2_cand).await.expect("publish v2");
    let _ = h2.wait_drain().await;

    let v2_res = svc
        .clone()
        .oneshot(
            req_builder()
                .uri("/secret")
                .header(X_API_KEY_HEADER, &raw_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        v2_res.status(),
        StatusCode::UNAUTHORIZED,
        "revoked key MUST NOT resurrect when v2 replaces the underlying ApiKeyStore"
    );

    // 回切到携带全新存储的 v1 规格，仍必须 100% 返回 401！
    let (rb_cand, _rb_store) = make_candidate();
    let h3 = publisher.rollback_to_spec(rb_cand).await.expect("rollback");
    let _ = h3.wait_drain().await;

    let rb_res = svc
        .oneshot(
            req_builder()
                .uri("/secret")
                .header(X_API_KEY_HEADER, &raw_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        rb_res.status(),
        StatusCode::UNAUTHORIZED,
        "revoked key MUST NOT resurrect after rollback_to_spec"
    );
    let _ = publisher.shutdown().await;
}

#[tokio::test]
async fn h10_global_shared_admission_controller_caps_concurrency_across_reloads() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let (tx1, rx1) = mpsc::channel::<Result<Bytes, Infallible>>(2);
    let (tx2, rx2) = mpsc::channel::<Result<Bytes, Infallible>>(2);
    let rxs = Arc::new(Mutex::new(vec![rx2, rx1]));

    let v1_builder = KastronApp::builder()
        .max_concurrency(2)
        .max_wait_queue(0)
        .route(
            RouteSpec::get("slow", "/slow", AccessPolicy::Public),
            move || {
                let rxs = Arc::clone(&rxs);
                async move {
                    let rx = rxs.lock().unwrap().pop().expect("rx slot");
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::new(ChannelBody { rx }))
                        .unwrap()
                }
            },
        );
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(v1_builder),
        audit,
        ReloadConfig::default(),
    )
    .await
    .expect("bootstrap");
    let svc = publisher.service();

    let r1 = svc
        .clone()
        .oneshot(req_builder().uri("/slow").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let r2 = svc
        .clone()
        .oneshot(req_builder().uri("/slow").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(publisher.available_concurrency_permits(), 0);

    // 发布 v2（同样声明 max_concurrency(2)）：绝不可叠加成 2+2=4！
    let v2_builder = KastronApp::builder()
        .max_concurrency(2)
        .max_wait_queue(0)
        .route(
            RouteSpec::get("v2", "/v2", AccessPolicy::Public),
            || async { ApiOk::new(json!({ "v": 2 })) },
        );
    let h2 = publisher
        .publish(SnapshotCandidate::new(v2_builder))
        .await
        .expect("publish v2");

    let overloaded = svc
        .clone()
        .oneshot(req_builder().uri("/v2").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        overloaded.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "v2 MUST share global concurrency cap with in-flight v1 requests"
    );

    drop(tx1);
    let _ = r1.into_body().collect().await;
    let ok_v2 = svc
        .oneshot(req_builder().uri("/v2").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ok_v2.status(), StatusCode::OK);

    drop(tx2);
    let _ = r2.into_body().collect().await;
    let _ = h2.wait_drain().await;
    let _ = publisher.shutdown().await;
}

#[tokio::test]
async fn medium_low_config_consistency_version_exhaustion_waker_drop_and_shared_stats() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(
            KastronApp::builder()
                .max_connections(16)
                .header_read_timeout(Duration::from_secs(5))
                .stream_idle_timeout(Duration::from_secs(10))
                .route(
                    RouteSpec::get("ok", "/ok", AccessPolicy::Public),
                    || async { ApiOk::new(json!({ "ok": true })) },
                ),
        ),
        audit,
        ReloadConfig::default(),
    )
    .await
    .expect("bootstrap");

    let err_conn = publisher
        .publish(SnapshotCandidate::new(
            KastronApp::builder()
                .max_connections(8)
                .header_read_timeout(Duration::from_secs(5))
                .stream_idle_timeout(Duration::from_secs(10)),
        ))
        .await
        .expect_err("changing max_connections must be rejected");
    assert!(matches!(
        err_conn,
        ReloadError::UnsupportedConfigChange {
            field: "max_connections",
            ..
        }
    ));

    let err_hdr = publisher
        .publish(SnapshotCandidate::new(
            KastronApp::builder()
                .max_connections(16)
                .header_read_timeout(Duration::from_secs(9))
                .stream_idle_timeout(Duration::from_secs(10)),
        ))
        .await
        .expect_err("changing header_read_timeout must be rejected");
    assert!(matches!(
        err_hdr,
        ReloadError::UnsupportedConfigChange {
            field: "header_read_timeout",
            ..
        }
    ));

    // 跨版本统计不重置，且退休快照的 probe_request 返回 None。
    let svc = publisher.service();
    let v1_snap = publisher.current_snapshot();
    let res1 = svc
        .clone()
        .oneshot(req_builder().uri("/ok").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let _ = res1.into_body().collect().await.unwrap();
    assert_eq!(svc.stats().completed, 1);

    let h2 = publisher
        .publish(SnapshotCandidate::new(
            KastronApp::builder()
                .max_connections(16)
                .header_read_timeout(Duration::from_secs(5))
                .stream_idle_timeout(Duration::from_secs(10))
                .route(
                    RouteSpec::get("ok2", "/ok", AccessPolicy::Public),
                    || async { ApiOk::new(json!({ "ok": 2 })) },
                ),
        ))
        .await
        .expect("publish v2 with matching connection baseline");
    let _ = h2.wait_drain().await;
    assert!(
        v1_snap
            .probe_request(req_builder().uri("/ok").body(Body::empty()).unwrap())
            .await
            .is_none(),
        "retired snapshot probe_request must return None"
    );

    let res2 = svc
        .clone()
        .oneshot(req_builder().uri("/ok").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let _ = res2.into_body().collect().await.unwrap();
    assert_eq!(svc.stats().completed, 2);
    assert_eq!(svc.current_snapshot_stats().completed, 1);

    // register_routes 与 probe panic 均纳入脱敏边界。
    struct PanicRouteMod;
    impl KastronModule for PanicRouteMod {
        fn name(&self) -> &'static str {
            "panic-route"
        }
        fn register_routes(&self, _builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
            panic!("secret route registration failure");
        }
    }
    let route_panic_err = publisher
        .publish(
            SnapshotCandidate::new(
                KastronApp::builder()
                    .max_connections(16)
                    .header_read_timeout(Duration::from_secs(5))
                    .stream_idle_timeout(Duration::from_secs(10)),
            )
            .with_module(PanicRouteMod),
        )
        .await
        .expect_err("panicking register_routes must return ReloadError");
    assert!(matches!(
        route_panic_err,
        ReloadError::RouteRegistrationPanicked { ref module } if module == "panic-route"
    ));

    let probe_panic_err = publisher
        .publish(
            SnapshotCandidate::new(
                KastronApp::builder()
                    .max_connections(16)
                    .header_read_timeout(Duration::from_secs(5))
                    .stream_idle_timeout(Duration::from_secs(10)),
            )
            .with_probe(|_snap| {
                Box::pin(async {
                    panic!("secret probe boom");
                })
            }),
        )
        .await
        .expect_err("panicking probe must return ProbeFailed");
    assert!(matches!(probe_panic_err, ReloadError::ProbeFailed { .. }));
    let _ = publisher.shutdown().await;

    // SnapshotVersion(u64::MAX) 溢出返回 ReloadError::VersionExhausted。
    let pub_max = SnapshotPublisher::bootstrap_at_version(
        SnapshotVersion(u64::MAX),
        SnapshotCandidate::new(KastronApp::builder()),
        Arc::new(InMemoryAuditSink::new()),
        ReloadConfig::default(),
    )
    .await
    .expect("bootstrap at max");
    let ver_err = pub_max
        .publish(SnapshotCandidate::new(KastronApp::builder()))
        .await
        .expect_err("u64::MAX + 1 must fail with VersionExhausted");
    assert!(matches!(
        ver_err,
        ReloadError::VersionExhausted {
            current: SnapshotVersion(u64::MAX)
        }
    ));
    let _ = pub_max.shutdown().await;

    // 自定义 Waker 析构 panic 时，SnapshotLease::release_once 必须先完成归零再锁外析构 Waker。
    let tracker = SnapshotLeaseTracker::new(SnapshotVersion(9));
    let mut lease = tracker.try_acquire().unwrap();
    let dropped_flag = Arc::new(AtomicUsize::new(0));

    struct PanicOnDropWake {
        dropped: Arc<AtomicUsize>,
        woken: AtomicUsize,
    }
    impl Wake for PanicOnDropWake {
        fn wake(self: Arc<Self>) {
            self.woken.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl Drop for PanicOnDropWake {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::AcqRel);
            panic!("custom waker drop panic");
        }
    }

    let waker = Waker::from(Arc::new(PanicOnDropWake {
        dropped: Arc::clone(&dropped_flag),
        woken: AtomicUsize::new(0),
    }));
    let mut cx = Context::from_waker(&waker);
    assert!(lease.poll_cancelled(&mut cx).is_pending());
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(waker)));

    let drop_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lease.release();
    }));
    assert!(
        drop_res.is_err(),
        "waker drop panic should occur outside lock"
    );
    assert_eq!(tracker.active_leases(), 0);
    assert_eq!(dropped_flag.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn dropping_all_publishers_finalizes_in_flight_audited_commit_without_leak() {
    use crate::audit::{AuditError, AuditEvent, AuditFuture, AuditSink};
    use tokio::sync::Notify;

    struct GateAuditSink {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        committed: Arc<Notify>,
        armed: Arc<std::sync::atomic::AtomicBool>,
        events: Arc<std::sync::Mutex<Vec<AuditEvent>>>,
    }
    impl AuditSink for GateAuditSink {
        fn append(&self, event: AuditEvent) -> AuditFuture<'_> {
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            let committed = Arc::clone(&self.committed);
            let should_gate = self.armed.swap(false, Ordering::AcqRel);
            let events = Arc::clone(&self.events);
            Box::pin(async move {
                if should_gate {
                    entered.notify_one();
                    release.notified().await;
                }
                events.lock().unwrap().push(event);
                if should_gate {
                    committed.notify_one();
                }
                Ok::<(), AuditError>(())
            })
        }
    }

    struct FlagShutdownMod(Arc<std::sync::atomic::AtomicBool>);
    impl KastronModule for FlagShutdownMod {
        fn name(&self) -> &'static str {
            "v1-tracked-mod"
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let flag = Arc::clone(&self.0);
            Box::pin(async move {
                flag.store(true, Ordering::Release);
                Ok(())
            })
        }
    }

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let committed = Arc::new(Notify::new());
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let audit_events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::new(GateAuditSink {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        committed: Arc::clone(&committed),
        armed: Arc::clone(&armed),
        events: Arc::clone(&audit_events),
    });

    let v1_shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(KastronApp::builder().route(
            RouteSpec::get("ver", "/v", AccessPolicy::public()),
            || async { "v1" },
        ))
        .with_module(FlagShutdownMod(Arc::clone(&v1_shutdown))),
        sink,
        ReloadConfig::new().with_drain_timeout(Duration::from_millis(200)),
    )
    .await
    .expect("bootstrap");
    let svc = publisher.service();

    // 开启审计门控，发起 v2 发布；待进入 audit.append 后取消 publish future，随后放行审计落盘并在确认落盘瞬间释放最后一个 publisher 句柄。
    armed.store(true, Ordering::Release);
    let cand_v2 = SnapshotCandidate::new(KastronApp::builder().route(
        RouteSpec::get("ver", "/v", AccessPolicy::public()),
        || async { "v2" },
    ));
    {
        let mut pub_fut = Box::pin(publisher.publish(cand_v2));
        tokio::select! {
            _ = &mut pub_fut => panic!("publish must pause inside audit append"),
            _ = entered.notified() => {}
        }
    }
    let committed_wait = committed.notified();
    tokio::pin!(committed_wait);
    committed_wait.as_mut().enable();
    release.notify_one();
    committed_wait.await;
    // 在审计已确认落盘的瞬间释放最后一个 SnapshotPublisher 句柄（触发 cmd_rx.recv() == None）。
    drop(publisher);

    // 后台 actor 必须把已落盘 Committed 审计的 v2 原子切上线上服务，并排空清理 v1 模块（绝无审计分裂或模块泄漏）。
    tokio::time::timeout(Duration::from_secs(2), async {
        while svc.current_version() != SnapshotVersion::new(2)
            || !v1_shutdown.load(Ordering::Acquire)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(
        "in-flight audited commit must finalize and drain v1 even after all publisher handles drop",
    );
    assert_eq!(svc.current_version(), SnapshotVersion::new(2));
    assert!(v1_shutdown.load(Ordering::Acquire));

    // 同步验证：若候选仍卡在 on_init 未写审计时释放最后一个 publisher 句柄，cancel_tx 立即中断初始化并清理前置模块。
    struct StuckInitMod(Arc<Notify>);
    impl KastronModule for StuckInitMod {
        fn name(&self) -> &'static str {
            "stuck-init"
        }
        fn on_init<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let n = Arc::clone(&self.0);
            Box::pin(async move {
                n.notify_one();
                std::future::pending::<()>().await;
                Ok(())
            })
        }
    }
    let pre_shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stuck_entered = Arc::new(Notify::new());
    let pub2 = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(KastronApp::builder().route(
            RouteSpec::get("ver", "/v", AccessPolicy::public()),
            || async { "v1" },
        )),
        Arc::new(InMemoryAuditSink::new()),
        ReloadConfig::new(),
    )
    .await
    .expect("bootstrap pub2");
    let cand_stuck = SnapshotCandidate::new(KastronApp::builder().route(
        RouteSpec::get("ver", "/v", AccessPolicy::public()),
        || async { "v2" },
    ))
    .with_module(FlagShutdownMod(Arc::clone(&pre_shutdown)))
    .with_module(StuckInitMod(Arc::clone(&stuck_entered)));
    {
        let mut pub_fut = Box::pin(pub2.publish(cand_stuck));
        tokio::select! {
            _ = &mut pub_fut => panic!("publish must block in stuck on_init"),
            _ = stuck_entered.notified() => {}
        }
    }
    drop(pub2);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !pre_shutdown.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dropping last publisher while candidate stuck in on_init must cancel and roll back");
}
