use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::StatusCode;
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;

use crate::tests::req_builder;
use crate::{
    AccessPolicy, ApiOk, AuditOperation, DrainOutcome, InMemoryAuditSink, KastronApp,
    KastronModule, ModuleContext, ModuleFuture, ReloadConfig, RevokeAuditError, RouteSpec,
    SnapshotCandidate, SnapshotLeaseTracker, SnapshotPublisher, SnapshotVersion,
};

#[tokio::test]
async fn retired_snapshot_rejects_try_acquire_and_shutdown_returns_503() {
    let tracker = SnapshotLeaseTracker::new(SnapshotVersion(1));
    let l1 = tracker.try_acquire().expect("active snapshot grants lease");
    assert_eq!(tracker.active_leases(), 1);

    tracker.mark_draining();
    assert!(tracker.is_draining());
    assert!(
        tracker.try_acquire().is_none(),
        "retired snapshot must reject new try_acquire"
    );

    // 仅允许从已持有的活跃租约克隆延续（保留 RETIRED_BIT），归零后绝不可从 0 涨回 1。
    let upgrade = l1
        .try_clone()
        .expect("active lease must clone monotonically while count > 0");
    assert_eq!(tracker.active_leases(), 2);
    assert!(tracker.is_draining());
    drop(l1);
    assert_eq!(tracker.active_leases(), 1);
    drop(upgrade);
    assert_eq!(tracker.active_leases(), 0);
    assert!(tracker.is_draining());
    assert!(
        tracker.try_acquire().is_none(),
        "retired snapshot with 0 leases must never increment back to 1"
    );

    // 验证 Publisher::shutdown 后，后续请求在入口即返回确定性 503 且绝不触发已停机 handler。
    let handler_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&handler_hits);
    let builder = KastronApp::builder().route(
        RouteSpec::get("live.check", "/live", AccessPolicy::Public),
        move || {
            let hits_clone = Arc::clone(&hits_clone);
            async move {
                hits_clone.fetch_add(1, Ordering::AcqRel);
                ApiOk::new(json!({ "ok": true }))
            }
        },
    );
    let audit = Arc::new(InMemoryAuditSink::new());
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(builder),
        audit.clone(),
        ReloadConfig::default(),
    )
    .await
    .expect("bootstrap");
    let svc = publisher.service();

    let first_shutdown = publisher.shutdown().await;
    assert_eq!(first_shutdown.outcome, DrainOutcome::Clean);

    // 重复 shutdown 必须幂等，绝不追加冗余 ModuleShutdown 审计事件。
    let second_shutdown = publisher.shutdown().await;
    assert_eq!(
        second_shutdown.retired_version,
        first_shutdown.retired_version
    );
    let shutdown_audits: Vec<_> = audit
        .events()
        .into_iter()
        .filter(|e| e.operation == AuditOperation::ModuleShutdown)
        .collect();
    assert_eq!(
        shutdown_audits.len(),
        1,
        "idempotent shutdown must emit ModuleShutdown audit at most once"
    );

    let res = svc
        .oneshot(req_builder().uri("/live").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        handler_hits.load(Ordering::Acquire),
        0,
        "requests after shutdown must never enter retired routes/modules"
    );
    let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(payload["error"]["code"], "service_unavailable");
}

#[tokio::test]
async fn wait_for_zero_never_loses_wakeup_under_concurrent_release() {
    for round in 0..100u64 {
        let tracker = SnapshotLeaseTracker::new(SnapshotVersion(round + 1));
        let lease = tracker.try_acquire().unwrap();
        let releaser = tokio::spawn(async move {
            tokio::task::yield_now().await;
            drop(lease);
        });
        tokio::time::timeout(Duration::from_millis(500), tracker.wait_for_zero())
            .await
            .expect("wait_for_zero must never miss wakeup");
        releaser.await.unwrap();
    }
}

#[tokio::test]
async fn publisher_audited_revoke_blocks_immediately_and_reserves_seq_on_audit_failure() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(KastronApp::builder()),
            audit.clone(),
            ReloadConfig::default(),
        )
        .await
        .expect("bootstrap"),
    );

    // 1. 审计持久化故障下调用 audited_revoke：吊销必须立即生效，且保留 pending_event.seq 占位不被后续 publish 复用。
    audit.inject_next_failure("audit fs offline");
    let revoked_flag = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&revoked_flag);
    let err = publisher
        .audited_revoke(
            "api_key:leaked",
            Some("compromised".to_owned()),
            move || async move {
                flag_clone.store(true, Ordering::Release);
                Ok::<bool, std::io::Error>(true)
            },
        )
        .await
        .expect_err("audit failure must surface compensation error");
    assert!(revoked_flag.load(Ordering::Acquire));

    let pending_seq = match err {
        RevokeAuditError::AuditAppendFailedAfterRevoke { pending_record, .. } => pending_record
            .last_attempted_seq
            .expect("last_attempted_seq"),
        other => panic!("expected AuditAppendFailedAfterRevoke, got {other:?}"),
    };
    assert_eq!(pending_seq, 2);

    // 故障恢复后发布 v2：序列器自动冲刷待补吊销记录（seq=2），随后 v2 获得严格递增的新序号（seq=3）。
    let h2 = publisher
        .publish(SnapshotCandidate::new(KastronApp::builder()))
        .await
        .expect("publish v2 after revoke failure");
    assert!(
        h2.audit_seq > pending_seq,
        "subsequent publish seq {} must not reuse pending revoke seq {}",
        h2.audit_seq,
        pending_seq
    );
    assert_eq!(publisher.pending_audit_count(), 0);
    let _ = h2.wait_drain().await;

    // 2. 慢盘 publish 持审计锁期间，紧急 audited_revoke 必须无阻塞先行完成吊销。
    audit.set_write_delay(Some(Duration::from_millis(160)));
    let p_pub = Arc::clone(&publisher);
    let slow_publish = tokio::spawn(async move {
        p_pub
            .publish(SnapshotCandidate::new(KastronApp::builder()))
            .await
            .expect("slow publish ok")
    });
    // 等待 slow_publish 进入审计写盘持锁阶段。
    tokio::time::sleep(Duration::from_millis(20)).await;

    let urgent_revoked = Arc::new(AtomicBool::new(false));
    let urgent_flag = Arc::clone(&urgent_revoked);
    let p_rev = Arc::clone(&publisher);
    let revoke_task = tokio::spawn(async move {
        p_rev
            .audited_revoke("api_key:urgent", None, move || async move {
                urgent_flag.store(true, Ordering::Release);
                Ok::<bool, std::io::Error>(true)
            })
            .await
            .expect("urgent revoke ok")
    });

    // 在慢盘 publish 尚未释放审计锁之前（仅 30ms），吊销必须已生效！
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        urgent_revoked.load(Ordering::Acquire),
        "revoke_op MUST execute before acquiring audit sequence lock"
    );

    let _ = slow_publish.await.unwrap().wait_drain().await;
    let (revoked_ok, _seq) = revoke_task.await.unwrap();
    assert!(revoked_ok);
    audit.set_write_delay(None);
}

#[tokio::test]
async fn pre_commit_drain_cancel_delivers_complete_503_json_body() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let started = Arc::new(tokio::sync::Notify::new());
    let started_clone = Arc::clone(&started);

    let v1_builder = KastronApp::builder().route(
        RouteSpec::get("slow.header", "/slow-header", AccessPolicy::Public),
        move || {
            let started_clone = Arc::clone(&started_clone);
            async move {
                started_clone.notify_one();
                std::future::pending::<ApiOk<serde_json::Value>>().await
            }
        },
    );
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(v1_builder),
        audit,
        ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(60))
            .with_force_cancel_grace(Duration::from_millis(300)),
    )
    .await
    .expect("bootstrap");
    let svc = publisher.service();
    let v1_snap = publisher.current_snapshot();

    let req_task = tokio::spawn(async move {
        svc.oneshot(
            req_builder()
                .uri("/slow-header")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    });
    started.notified().await;
    assert_eq!(v1_snap.active_leases(), 1);

    let handle = publisher
        .publish(SnapshotCandidate::new(KastronApp::builder()))
        .await
        .expect("publish v2");

    // 排空超时触发强制取消：请求应在头提交前短路为完整 503 JSON（绝不被 DrainCancelled 拦腰截断）。
    let res = req_task.await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes: Bytes = res
        .into_body()
        .collect()
        .await
        .expect("503 JSON error body must stream to completion without DrainCancelled truncation")
        .to_bytes();
    let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON 503 body");
    assert_eq!(parsed["error"]["code"], "service_unavailable");

    let drain = handle.wait_drain().await;
    assert_eq!(
        drain.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        }
    );
    assert_eq!(v1_snap.active_leases(), 0);
}

struct PanickingShutdownModule;

impl KastronModule for PanickingShutdownModule {
    fn name(&self) -> &'static str {
        "panic-shutdown"
    }

    fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        Box::pin(async {
            panic!("secret module shutdown boom");
        })
    }
}

#[tokio::test]
async fn panicking_module_shutdown_never_panics_wait_drain_and_records_error() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(KastronApp::builder()).with_module(PanickingShutdownModule),
        audit,
        ReloadConfig::new().with_module_shutdown_timeout(Duration::from_millis(200)),
    )
    .await
    .expect("bootstrap");

    let handle = publisher
        .publish(SnapshotCandidate::new(KastronApp::builder()))
        .await
        .expect("publish v2");
    let drain = handle.wait_drain().await;
    assert_eq!(drain.retired_version, SnapshotVersion(1));
    assert_eq!(drain.module_shutdown.module_errors.len(), 1);
    assert_eq!(
        drain.module_shutdown.module_errors[0].module,
        "panic-shutdown"
    );
}
