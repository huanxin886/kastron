//! M2 回切新提交、JSONL 持久化审计重启恢复/损坏尾行截断、吊销争锁自动补偿与跨存储防复活、
//! 以及优雅停机逆拓扑清理集成测试。

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use http::StatusCode;

use crate::common::send_simple;
use crate::m2::{
    LifecycleTrace, RunningReloadableServer, TempTestDir, TraceModule, versioned_builder,
};
use kastron::{
    AuditOperation, AuditOutcome, DrainOutcome, InMemoryAuditSink, JsonlFileAuditSink,
    ReloadConfig, ReloadError, ServiceKey, SnapshotCandidate, SnapshotPublisher, SnapshotVersion,
};

#[cfg(feature = "auth")]
use crate::common::send_raw;
#[cfg(feature = "auth")]
use crate::m2::BarrierAuditSink;
#[cfg(feature = "auth")]
use kastron::{
    AccessPolicy, ApiKeyMutateFuture, ApiKeyRecord, ApiKeyRevoker, ApiKeyVerifier, ApiOk,
    InMemoryApiKeyStore, KastronApp, RevokeAuditError, RouteSpec, VerifiedCaller,
};
#[cfg(feature = "auth")]
use tokio::sync::Notify;

const SVC_DB: &[ServiceKey] = &[ServiceKey::named("svc.db")];
const SVC_CACHE: &[ServiceKey] = &[ServiceKey::named("svc.cache")];
const SVC_API: &[ServiceKey] = &[ServiceKey::named("svc.api")];

#[tokio::test]
async fn rollback_new_commit_and_jsonl_recovery_with_corrupted_tail_truncation() {
    let dir = TempTestDir::new("jsonl_audit");
    let audit_path = dir.join("audit.jsonl");

    // 1. 首次启动：v1 -> publish v2 -> rollback_to_spec(v1 spec) 成为 v3。
    let (sink, init_report) = JsonlFileAuditSink::open_and_recover(&audit_path)
        .await
        .expect("open fresh jsonl audit sink");
    assert!(init_report.is_clean());
    assert_eq!(init_report.valid_event_count, 0);

    let config = ReloadConfig::new()
        .with_drain_timeout(Duration::from_millis(300))
        .with_module_shutdown_timeout(Duration::from_millis(500));

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(versioned_builder("v1-spec", false)).with_reason("bootstrap v1"),
            Arc::new(sink.clone()),
            config.clone(),
        )
        .await
        .expect("bootstrap v1"),
    );
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v1-spec"
    );

    let h2 = publisher
        .publish(
            SnapshotCandidate::new(versioned_builder("v2-spec", false)).with_reason("upgrade v2"),
        )
        .await
        .expect("publish v2");
    assert_eq!(h2.version, SnapshotVersion::new(2));
    assert_eq!(h2.wait_drain().await.outcome, DrainOutcome::Clean);
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v2-spec"
    );

    // 回切必须作为版本号严格递增的新提交（v3）与独立 Rollback 审计记录落地。
    let h3 = publisher
        .rollback_to_spec(
            SnapshotCandidate::new(versioned_builder("v1-spec-restored", false))
                .with_reason("rollback to v1 semantics"),
        )
        .await
        .expect("rollback as v3");
    assert_eq!(h3.version, SnapshotVersion::new(3));
    assert_eq!(h3.previous_version, SnapshotVersion::new(2));
    assert_eq!(h3.wait_drain().await.outcome, DrainOutcome::Clean);
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v1-spec-restored"
    );

    let shutdown_report = server.shutdown().await;
    assert_eq!(shutdown_report.outcome, DrainOutcome::Clean);
    assert!(shutdown_report.audit_persisted);
    assert_eq!(shutdown_report.pending_audit_events, 0);
    drop(publisher);
    drop(sink);

    // 2. 重启离线恢复（有界元数据）+ 流式按需读取事件核对严格递增序列。
    let recovered = JsonlFileAuditSink::recover_and_verify_path(&audit_path)
        .await
        .expect("recover jsonl after clean shutdown");
    assert!(recovered.is_clean());
    assert!(recovered.valid_event_count >= 5);

    let events = JsonlFileAuditSink::read_events_from_path(&audit_path, 256)
        .await
        .expect("stream-read recovered audit events");
    assert_eq!(events.len() as u64, recovered.valid_event_count);
    assert!(
        events
            .iter()
            .any(|e| e.operation == AuditOperation::Publish && e.target_version == Some(1))
    );
    assert!(
        events
            .iter()
            .any(|e| e.operation == AuditOperation::Publish && e.target_version == Some(2))
    );
    assert!(events.iter().any(|e| {
        e.operation == AuditOperation::Rollback
            && e.target_version == Some(3)
            && e.outcome == AuditOutcome::Committed
    }));
    for pair in events.windows(2) {
        assert!(
            pair[0].seq < pair[1].seq,
            "recovered seq must stay monotonic"
        );
    }
    let clean_count = recovered.valid_event_count;
    let last_clean_seq = recovered
        .last_valid_seq
        .expect("recovered must have last_valid_seq");

    // 3. 模拟崩溃半写尾行（未闭合 JSON 且无换行），验证脱敏损坏报告与尾截断恢复。
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&audit_path)
            .expect("open audit file to inject corrupted tail");
        f.write_all(br#"{"seq":9999,"operation":"publish","target":"snapshot:v99"#)
            .expect("write half-written tail");
        f.flush().expect("flush half-written tail");
    }

    let (reopened_sink, corrupted_report) = JsonlFileAuditSink::open_and_recover(&audit_path)
        .await
        .expect("reopen jsonl with corrupted tail");
    assert!(!corrupted_report.is_clean());
    assert!(corrupted_report.has_corrupted_tail());
    assert!(corrupted_report.corrupted_middle_lines.is_empty());
    assert_eq!(corrupted_report.valid_event_count, clean_count);
    assert_eq!(corrupted_report.last_valid_seq, Some(last_clean_seq));
    let tail_info = corrupted_report
        .corrupted_tail
        .as_ref()
        .expect("corrupted tail metadata");
    assert!(tail_info.digest_fnv1a64.starts_with("fnv1a64:"));
    assert!(tail_info.byte_len > 0);
    assert!(
        reopened_sink.is_quarantined(),
        "unresolved corrupted tail must quarantine sink before truncation"
    );

    let truncated_report = reopened_sink
        .truncate_corrupted_tail()
        .await
        .expect("truncate corrupted tail");
    assert!(truncated_report.is_clean());
    assert_eq!(truncated_report.valid_event_count, clean_count);
    assert_eq!(reopened_sink.last_seq(), last_clean_seq);
    assert!(!reopened_sink.is_quarantined());

    // 4. 基于恢复后的 last_seq 重启新发布器，确认审计序号严密衔接不冲突。
    let publisher2 = SnapshotPublisher::bootstrap_with_last_audit_seq(
        SnapshotCandidate::new(versioned_builder("v1-after-restart", false))
            .with_reason("restarted publisher"),
        Arc::new(reopened_sink.clone()),
        reopened_sink.last_seq(),
        config,
    )
    .await
    .expect("bootstrap restarted publisher");
    assert_eq!(publisher2.last_audit_seq().await, last_clean_seq + 1);
    let _ = publisher2.shutdown().await;

    let final_report = reopened_sink
        .recover_and_verify()
        .await
        .expect("final verify after restart");
    assert!(final_report.is_clean());
    assert!(final_report.valid_event_count >= clean_count + 2);
}

#[cfg(feature = "auth")]
struct NotifyingRevoker {
    inner: Arc<InMemoryApiKeyStore>,
    revoked_signal: Arc<Notify>,
}

#[cfg(feature = "auth")]
impl ApiKeyRevoker for NotifyingRevoker {
    fn revoke_key<'a>(&'a self, key_id: &'a str) -> ApiKeyMutateFuture<'a> {
        let inner = Arc::clone(&self.inner);
        let sig = Arc::clone(&self.revoked_signal);
        Box::pin(async move {
            let res = inner.revoke_key(key_id).await;
            sig.notify_one();
            res
        })
    }
}

#[cfg(feature = "auth")]
fn build_auth_snapshot(
    label: &'static str,
    keys: &[(&str, &str, &str)],
) -> (SnapshotCandidate, Arc<InMemoryApiKeyStore>) {
    let store = Arc::new(InMemoryApiKeyStore::new());
    for &(kid, secret, subject) in keys {
        store
            .insert(ApiKeyRecord::from_secret(kid, secret).with_subject(subject))
            .expect("insert api key");
    }
    let builder = KastronApp::builder()
        .auth_verifier(
            "api_key",
            ApiKeyVerifier::from_shared_store("api_key", Arc::clone(&store)),
        )
        .route(
            RouteSpec::get("secret.read", "/secret", AccessPolicy::protected("api_key")),
            move |caller: VerifiedCaller| async move {
                ApiOk::new(serde_json::json!({
                    "subject": caller.subject(),
                    "label": label,
                }))
            },
        );
    (
        SnapshotCandidate::new(builder).with_reason(format!("auth {label}")),
        store,
    )
}

#[cfg(feature = "auth")]
#[tokio::test]
async fn audited_revoke_barrier_contention_auto_compensation_and_cross_store_anti_resurrection() {
    let audit = Arc::new(BarrierAuditSink::new());
    let base_keys = [
        ("k_live", "secret_live_token_01", "alice"),
        ("k_second", "secret_second_token_02", "bob"),
        ("k_good", "secret_good_token_03", "carol"),
    ];

    let (v1_cand, store_v1) = build_auth_snapshot("auth-v1", &base_keys);
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            v1_cand,
            audit.clone(),
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_millis(250))
                .with_module_shutdown_timeout(Duration::from_millis(300)),
        )
        .await
        .expect("bootstrap auth v1"),
    );
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    let req_live = b"GET /secret HTTP/1.1\r\nHost: localhost\r\nX-API-Key: k_live.secret_live_token_01\r\nConnection: close\r\n\r\n";
    let req_second = b"GET /secret HTTP/1.1\r\nHost: localhost\r\nX-API-Key: k_second.secret_second_token_02\r\nConnection: close\r\n\r\n";
    let req_good = b"GET /secret HTTP/1.1\r\nHost: localhost\r\nX-API-Key: k_good.secret_good_token_03\r\nConnection: close\r\n\r\n";

    // 吊销前真实 TCP 持有效 X-API-Key 返回 200。
    let ok_resp = send_raw(server.addr, req_live, false).await;
    assert_eq!(ok_resp.status, StatusCode::OK);
    assert_eq!(ok_resp.json()["subject"], "alice");

    // 1. H8 屏障固定审计写阻塞：publish(v2) 持有序列器写锁并停在审计落盘点，并发吊销必须立刻生效 401 且自动排队补录。
    let (audit_entered, audit_release) = audit.arm_next_barrier(None);
    let (v2_cand, store_v2) = build_auth_snapshot("auth-v2", &base_keys);
    let pub_for_v2 = Arc::clone(&publisher);
    let v2_task = tokio::spawn(async move { pub_for_v2.publish(v2_cand).await });

    tokio::time::timeout(Duration::from_secs(2), audit_entered.notified())
        .await
        .expect("v2 publish must block deterministically inside audit sink");

    let revoked_signal = Arc::new(Notify::new());
    let revoker = Arc::new(NotifyingRevoker {
        inner: Arc::clone(&store_v1),
        revoked_signal: Arc::clone(&revoked_signal),
    });
    let pub_for_revoke = Arc::clone(&publisher);
    let revoke_task = tokio::spawn(async move {
        pub_for_revoke
            .revoke_api_key(
                "api_key",
                revoker.as_ref(),
                "k_live",
                Some("revoked under blocked audit".to_owned()),
            )
            .await
    });

    tokio::time::timeout(Duration::from_secs(2), revoked_signal.notified())
        .await
        .expect("revocation must execute without waiting for blocked audit lock");

    // 审计锁仍被 v2 publish 占用时，真实 TCP 使用 k_live 必须立即返回 401！
    let contended_401 = send_raw(server.addr, req_live, false).await;
    assert_eq!(
        contended_401.status,
        StatusCode::UNAUTHORIZED,
        "revoked key must return 401 immediately while audit write lock is held by publish"
    );

    // 放行审计屏障：v2 发布完成且吊销审计紧随按严格递增序号落盘。
    audit_release.notify_one();
    let h2 = v2_task
        .await
        .expect("v2 task join")
        .expect("v2 publish must succeed");
    assert_eq!(h2.wait_drain().await.outcome, DrainOutcome::Clean);
    let (revoked_live, revoke_live_seq) = revoke_task
        .await
        .expect("revoke task join")
        .expect("queued revoke audit must flush cleanly after barrier release");
    assert!(revoked_live);
    assert!(revoke_live_seq > h2.audit_seq);

    // 2. H8 审计写盘失败 -> 返回 AuditAppendFailedAfterRevoke，立即 401，且下次发布自动按递增序号补偿落盘！
    audit.inject_next_failure("audit backend unreachable");
    let revoke_err = publisher
        .revoke_api_key(
            "api_key",
            store_v2.as_ref(),
            "k_second",
            Some("leaked second credential".to_owned()),
        )
        .await;
    let pending_record = match revoke_err {
        Err(RevokeAuditError::AuditAppendFailedAfterRevoke {
            revoked,
            pending_record,
            ..
        }) => {
            assert!(revoked, "revocation must have taken effect on store");
            assert_eq!(pending_record.draft.operation, AuditOperation::Revoke);
            assert_eq!(pending_record.draft.target, "api_key:k_second");
            pending_record
        }
        other => panic!("expected AuditAppendFailedAfterRevoke, got {other:?}"),
    };
    assert_eq!(publisher.pending_audit_count(), 1);

    let revoked_second_resp = send_raw(server.addr, req_second, false).await;
    assert_eq!(
        revoked_second_resp.status,
        StatusCode::UNAUTHORIZED,
        "revoked k_second must immediately return 401 even when audit sink failed"
    );

    // 3. H9 跨存储防复活：v3 携带全新 `InMemoryApiKeyStore`（内含全部旧 key），发布同时自动冲刷待补吊销审计，
    //    随后真实 TCP 验证已吊销 key 100% 返回 401、未吊销 key 返回 200。
    let (v3_cand, _store_v3) = build_auth_snapshot("auth-v3-fresh-store", &base_keys);
    let h3 = publisher
        .publish(v3_cand)
        .await
        .expect("v3 publish with fresh store must succeed and auto-flush pending revoke");
    assert_eq!(h3.wait_drain().await.outcome, DrainOutcome::Clean);
    assert_eq!(
        publisher.pending_audit_count(),
        0,
        "subsequent publish must auto-compensate pending revoke record"
    );

    // 核验补偿审计已自动落盘、带 `compensates_event_id` 且全序列严格单调递增。
    let events_after_v3 = audit.events();
    let comp_event = events_after_v3
        .iter()
        .find(|e| {
            e.operation == AuditOperation::Revoke
                && e.target == "api_key:k_second"
                && e.compensates_event_id.as_deref() == Some(pending_record.draft.event_id.as_str())
        })
        .expect("pending revoke event must be auto-compensated with compensates_event_id");
    assert!(
        comp_event.seq < h3.audit_seq,
        "compensation event must flush before v3 commit"
    );
    for pair in events_after_v3.windows(2) {
        assert!(
            pair[0].seq < pair[1].seq,
            "audit seq must strictly increase"
        );
    }

    assert_eq!(
        send_raw(server.addr, req_live, false).await.status,
        StatusCode::UNAUTHORIZED,
        "k_live MUST NOT resurrect across fresh v3 ApiKeyStore"
    );
    assert_eq!(
        send_raw(server.addr, req_second, false).await.status,
        StatusCode::UNAUTHORIZED,
        "k_second MUST NOT resurrect across fresh v3 ApiKeyStore"
    );
    let good_v3 = send_raw(server.addr, req_good, false).await;
    assert_eq!(good_v3.status, StatusCode::OK);
    assert_eq!(good_v3.json()["label"], "auth-v3-fresh-store");
    assert_eq!(good_v3.json()["subject"], "carol");

    // 4. H9 回切旧版（同样携全新存储含旧 key）仍 100% 返回 401，绝不复活。
    let (rb_cand, _store_rb) = build_auth_snapshot("auth-v4-rollback", &base_keys);
    let h4 = publisher
        .rollback_to_spec(rb_cand)
        .await
        .expect("rollback with fresh store must succeed");
    assert_eq!(h4.wait_drain().await.outcome, DrainOutcome::Clean);

    assert_eq!(
        send_raw(server.addr, req_live, false).await.status,
        StatusCode::UNAUTHORIZED,
        "k_live MUST NOT resurrect after rollback_to_spec"
    );
    assert_eq!(
        send_raw(server.addr, req_second, false).await.status,
        StatusCode::UNAUTHORIZED,
        "k_second MUST NOT resurrect after rollback_to_spec"
    );
    let good_v4 = send_raw(server.addr, req_good, false).await;
    assert_eq!(good_v4.status, StatusCode::OK);
    assert_eq!(good_v4.json()["label"], "auth-v4-rollback");

    let drain = server.shutdown().await;
    assert_eq!(drain.outcome, DrainOutcome::Clean);
}

#[tokio::test]
async fn reloadable_server_graceful_shutdown_cleans_modules_in_reverse_topo_order() {
    let trace = LifecycleTrace::new();
    let audit = Arc::new(InMemoryAuditSink::new());

    // 刻意按乱序 [api, db, cache] 注册，验证初始化为 [db, cache, api]、优雅停机为 [api, cache, db]。
    let candidate = SnapshotCandidate::new(versioned_builder("v1-topo", false))
        .with_module(
            TraceModule::new("api", trace.clone())
                .provides(SVC_API)
                .requires(SVC_CACHE)
                .with_route("/api/info", "api.info", "v1")
                .with_bg_task(),
        )
        .with_module(
            TraceModule::new("db", trace.clone())
                .provides(SVC_DB)
                .with_bg_task(),
        )
        .with_module(
            TraceModule::new("cache", trace.clone())
                .provides(SVC_CACHE)
                .requires(SVC_DB)
                .with_bg_task(),
        );

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            candidate,
            audit,
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_millis(500))
                .with_module_shutdown_timeout(Duration::from_secs(1)),
        )
        .await
        .expect("bootstrap topo snapshot"),
    );

    assert_eq!(
        trace.snapshot(),
        vec!["init:db", "init:cache", "init:api"],
        "modules must initialize in topological order"
    );

    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;
    let info_resp = send_simple(server.addr, "GET", "/api/info").await;
    assert_eq!(info_resp.status, StatusCode::OK);
    assert_eq!(info_resp.json()["module"], "api");

    let drain_report = server.shutdown().await;
    assert_eq!(drain_report.outcome, DrainOutcome::Clean);
    assert!(!drain_report.module_shutdown_deferred);
    assert!(drain_report.audit_persisted);
    assert_eq!(drain_report.pending_audit_events, 0);
    assert_eq!(
        drain_report.module_shutdown.shutdown_order,
        vec!["api".to_owned(), "cache".to_owned(), "db".to_owned()],
        "graceful shutdown must clean active snapshot modules in strict reverse topological order"
    );
    assert!(drain_report.module_shutdown.module_errors.is_empty());
    assert_eq!(
        drain_report.module_shutdown.task_report.completed_cleanly,
        3
    );
    assert_eq!(drain_report.module_shutdown.task_report.forced_aborted, 0);

    let shutdown_trace: Vec<String> = trace
        .snapshot()
        .into_iter()
        .filter(|e| e.starts_with("shutdown:"))
        .collect();
    assert_eq!(
        shutdown_trace,
        vec!["shutdown:api", "shutdown:cache", "shutdown:db"]
    );

    // 停机后拒绝新的热发布请求。
    let err = publisher
        .publish(SnapshotCandidate::new(versioned_builder("v2-late", false)))
        .await
        .expect_err("publish after shutdown must be rejected");
    assert!(matches!(err, ReloadError::PublisherShuttingDown));
}
