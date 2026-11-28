//! M2 真实 TCP 热发布核心场景集成测试：
//! 1. 并发多写者串行发布：路由标签 `writer-*` 与最终提交版本号精确一一映射校验；
//! 2. 候选路由冲突 / 中途 `on_init` 失败逆序回滚 / `probe` 失败 / `AuditSink` 故障拒提交：
//!    用屏障固定候选在初始化/探活阶段，期间持续发真实 TCP 请求验证全程由 v1 稳定响应且无泄漏；
//! 3. 真实 TCP 确定性屏障帧与 HTTP/1.1 chunked 终止严格校验：分别验证强制取消中止、正常自然 EOF
//!    (`0\r\n\r\n`) 与对端主动断连三种终态，不靠吞掉读错误假通过。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};

use crate::common::send_simple;
use crate::m2::{
    ChunkedBodyStatus, LifecycleTrace, RunningReloadableServer, TraceModule, gated_stream_builder,
    parse_chunked_body_status, read_stream_headers, read_until_body_contains, versioned_builder,
};
use kastron::{
    AccessPolicy, ApiOk, AuditOperation, AuditOutcome, BuildError, DrainOutcome, InMemoryAuditSink,
    KastronApp, KastronError, KastronModule, ModuleContext, ModuleFuture, ReloadConfig,
    ReloadError, RouteSpec, ServiceKey, SnapshotCandidate, SnapshotPublisher, SnapshotVersion,
};

const SVC_A: &[ServiceKey] = &[ServiceKey::named("svc.a")];
const SVC_B: &[ServiceKey] = &[ServiceKey::named("svc.b")];
const SVC_C: &[ServiceKey] = &[ServiceKey::named("svc.c")];

/// 启动一个协作任务和一个顽固挂起任务的模块，用于验证排空超时后 `TaskSupervisor` 的两类任务回收。
struct BackgroundWorkerModule {
    cooperative_stopped: Arc<AtomicBool>,
}

impl KastronModule for BackgroundWorkerModule {
    fn name(&self) -> &'static str {
        "bg-worker"
    }

    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let stopped = Arc::clone(&self.cooperative_stopped);
        Box::pin(async move {
            ctx.spawn_cancellable_task("cooperative-worker", move |mut sig| async move {
                sig.cancelled().await;
                stopped.store(true, Ordering::Release);
            })
            .map_err(|e| KastronError::internal(e.to_string()))?;

            // 模拟忽略取消信号的顽固后台任务，验证 `TaskSupervisor` 在截止时间后强制 abort 回收。
            ctx.spawn_task("stubborn-worker", std::future::pending::<()>())
                .map_err(|e| KastronError::internal(e.to_string()))?;
            Ok(())
        })
    }
}

#[tokio::test]
async fn concurrent_publishers_serialize_without_lost_updates_and_monotonic_versions() {
    let audit = Arc::new(InMemoryAuditSink::new());
    // 施加轻微审计写入延迟放大并发写竞争窗口，确保串行写锁真正经受并发考验。
    audit.set_write_delay(Some(Duration::from_millis(8)));

    let config = ReloadConfig::new()
        .with_drain_timeout(Duration::from_millis(200))
        .with_module_shutdown_timeout(Duration::from_millis(300));
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(versioned_builder("v1", false)).with_reason("bootstrap v1"),
            audit.clone(),
            config,
        )
        .await
        .expect("bootstrap v1"),
    );

    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    let initial = send_simple(server.addr, "GET", "/version").await;
    assert_eq!(initial.status, StatusCode::OK);
    assert_eq!(initial.json()["label"], "v1");

    const WRITERS: usize = 8;
    let mut join_handles = Vec::with_capacity(WRITERS);
    for idx in 0..WRITERS {
        let pub_clone = Arc::clone(&publisher);
        join_handles.push(tokio::spawn(async move {
            let tag = format!("writer-{idx}");
            let tag_for_route = tag.clone();
            let builder = KastronApp::builder().route(
                RouteSpec::get("meta.version", "/version", AccessPolicy::public()),
                move || {
                    let t = tag_for_route.clone();
                    async move { ApiOk::new(serde_json::json!({ "label": t })) }
                },
            );
            let handle = pub_clone
                .publish(SnapshotCandidate::new(builder).with_reason(format!("publish by {tag}")))
                .await
                .expect("concurrent publish must succeed");
            (tag, handle)
        }));
    }

    let mut version_to_tag: HashMap<SnapshotVersion, String> = HashMap::with_capacity(WRITERS);
    let mut handles = Vec::with_capacity(WRITERS);
    for jh in join_handles {
        let (tag, handle) = jh.await.expect("writer task join");
        let prev = version_to_tag.insert(handle.version, tag);
        assert!(
            prev.is_none(),
            "duplicate SnapshotVersion assigned across concurrent writers: {}",
            handle.version
        );
        handles.push(handle);
    }

    let mut versions: Vec<u64> = handles.iter().map(|h| h.version.as_u64()).collect();
    versions.sort_unstable();
    let expected: Vec<u64> = (2..=(WRITERS as u64 + 1)).collect();
    assert_eq!(
        versions, expected,
        "concurrent publishers must produce strictly monotonic gap-free versions"
    );
    let final_version = SnapshotVersion::new(WRITERS as u64 + 1);
    assert_eq!(publisher.current_version(), final_version);

    // 等待全部被替换旧快照排空完成，确认零泄漏与审计已落盘。
    for handle in handles {
        let report = handle.wait_drain().await;
        assert_eq!(report.outcome, DrainOutcome::Clean);
        assert!(!report.module_shutdown_deferred);
        assert!(report.audit_persisted);
        assert_eq!(report.pending_audit_events, 0);
    }

    // 真实 TCP 必须精确命中映射到最终提交版本号的那个 `writer-*` 标签，杜绝任意标签假通过。
    let expected_final_tag = version_to_tag
        .get(&final_version)
        .expect("final version must map to an exact writer tag");
    let latest_resp = send_simple(server.addr, "GET", "/version").await;
    assert_eq!(latest_resp.status, StatusCode::OK);
    assert_eq!(
        latest_resp.json()["label"].as_str(),
        Some(expected_final_tag.as_str()),
        "live TCP /version must match exact writer mapped to final version {final_version}"
    );

    // 逐条核对审计事件：每个目标版本与对应 `publish by writer-*` 原因精确一一匹配。
    let publish_events: Vec<_> = audit
        .events()
        .into_iter()
        .filter(|e| e.operation == AuditOperation::Publish && e.outcome == AuditOutcome::Committed)
        .collect();
    assert_eq!(publish_events.len(), WRITERS + 1);
    assert_eq!(publish_events[0].target_version, Some(1));
    assert_eq!(publish_events[0].reason.as_deref(), Some("bootstrap v1"));
    for event in &publish_events[1..] {
        let ver = SnapshotVersion::new(event.target_version.expect("publish target_version"));
        let expected_reason = format!("publish by {}", version_to_tag[&ver]);
        assert_eq!(
            event.reason.as_deref(),
            Some(expected_reason.as_str()),
            "audit record for {ver} must match exact winning writer"
        );
    }
    for pair in publish_events.windows(2) {
        assert!(
            pair[0].seq < pair[1].seq,
            "audit seq must increase strictly"
        );
        assert!(
            pair[0].target_version < pair[1].target_version,
            "published target_version must increase strictly"
        );
    }

    let final_drain = server.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
}

#[tokio::test]
async fn failed_candidate_rejections_preserve_live_v1_tcp_traffic() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let config = ReloadConfig::new()
        .with_drain_timeout(Duration::from_millis(300))
        .with_module_shutdown_timeout(Duration::from_millis(500));

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(versioned_builder("v1-live", false)).with_reason("init v1"),
            audit.clone(),
            config,
        )
        .await
        .expect("bootstrap v1"),
    );
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    // 1. 候选路由冲突：两阶段构建预检直接拒收，旧快照无损。
    let conflict_builder = KastronApp::builder()
        .route(
            RouteSpec::get("dup.1", "/dup/{id}", AccessPolicy::public()),
            || async { ApiOk::new("a") },
        )
        .route(
            RouteSpec::get("dup.2", "/dup/{other}", AccessPolicy::public()),
            || async { ApiOk::new("b") },
        );
    let err = publisher
        .publish(SnapshotCandidate::new(conflict_builder))
        .await
        .expect_err("route conflict candidate must be rejected");
    assert!(
        matches!(
            err,
            ReloadError::Build(BuildError::ConflictingRoutePath { .. })
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v1-live"
    );

    // 2. 多模块中途 on_init 失败（用屏障固定候选停在 mod_c 初始化阶段，期间并发发真实 TCP 流量校验 v1 全程无损）。
    let init_fail_trace = LifecycleTrace::new();
    let init_entered = Arc::new(Notify::new());
    let init_release = Arc::new(Notify::new());
    let cand_init_fail = SnapshotCandidate::new(versioned_builder("v2-init-fail", false))
        .with_module(
            TraceModule::new("mod_c", init_fail_trace.clone())
                .provides(SVC_C)
                .requires(SVC_B)
                .with_init_gate(Arc::clone(&init_entered), Arc::clone(&init_release))
                .fail_init(),
        )
        .with_module(
            TraceModule::new("mod_a", init_fail_trace.clone())
                .provides(SVC_A)
                .with_bg_task(),
        )
        .with_module(
            TraceModule::new("mod_b", init_fail_trace.clone())
                .provides(SVC_B)
                .requires(SVC_A)
                .with_bg_task(),
        );
    let pub_for_init = Arc::clone(&publisher);
    let init_task = tokio::spawn(async move { pub_for_init.publish(cand_init_fail).await });

    tokio::time::timeout(Duration::from_secs(2), init_entered.notified())
        .await
        .expect("candidate must reach mod_c init barrier");
    // 候选卡在初始化阶段时持续发真实 TCP 请求，全程必须由 v1 稳定响应且无任何版本抖动。
    for _ in 0..8 {
        let resp = send_simple(server.addr, "GET", "/version").await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.json()["label"], "v1-live");
        assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    }
    init_release.notify_one();

    let err = init_task
        .await
        .expect("init publish task join")
        .expect_err("mid-chain init failure must abort publish");
    assert!(
        matches!(err, ReloadError::Module(_)),
        "unexpected error: {err:?}"
    );
    let events = init_fail_trace.snapshot();
    assert_eq!(
        &events[0..3],
        &["init:mod_a", "init:mod_b", "init:mod_c"],
        "modules must initialize in topological order"
    );
    let shutdowns: Vec<&str> = events
        .iter()
        .filter_map(|e| e.strip_prefix("shutdown:"))
        .collect();
    assert_eq!(
        shutdowns,
        vec!["mod_b", "mod_a"],
        "already-initialized modules must shut down in reverse topological order without shutting down failed mod_c"
    );
    assert!(events.iter().any(|e| e == "bg-stopped:mod_a"));
    assert!(events.iter().any(|e| e == "bg-stopped:mod_b"));
    assert_eq!(publisher.current_version(), SnapshotVersion::new(1));

    // 3. 候选探活 probe 失败（用屏障固定候选停在 probe 阶段，期间持续发真实 TCP 请求校验 v1 稳定服务）。
    let probe_trace = LifecycleTrace::new();
    let probe_entered = Arc::new(Notify::new());
    let probe_release = Arc::new(Notify::new());
    let pe = Arc::clone(&probe_entered);
    let pr = Arc::clone(&probe_release);
    let cand_probe_fail = SnapshotCandidate::new(versioned_builder("v2-probe-fail", false))
        .with_module(
            TraceModule::new("p_b", probe_trace.clone())
                .provides(SVC_B)
                .requires(SVC_A)
                .with_bg_task(),
        )
        .with_module(
            TraceModule::new("p_a", probe_trace.clone())
                .provides(SVC_A)
                .with_bg_task(),
        )
        .with_probe(move |_snap| {
            let pe = Arc::clone(&pe);
            let pr = Arc::clone(&pr);
            Box::pin(async move {
                pe.notify_one();
                pr.notified().await;
                Err(KastronError::service_unavailable(
                    "warmup health check failed",
                ))
            })
        });
    let pub_for_probe = Arc::clone(&publisher);
    let probe_task = tokio::spawn(async move { pub_for_probe.publish(cand_probe_fail).await });

    tokio::time::timeout(Duration::from_secs(2), probe_entered.notified())
        .await
        .expect("candidate must reach probe barrier");
    for _ in 0..8 {
        let resp = send_simple(server.addr, "GET", "/version").await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.json()["label"], "v1-live");
        assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    }
    probe_release.notify_one();

    let err = probe_task
        .await
        .expect("probe publish task join")
        .expect_err("probe failure must reject publish");
    assert!(
        matches!(err, ReloadError::ProbeFailed { version, .. } if version == SnapshotVersion::new(2)),
        "unexpected error: {err:?}"
    );
    let probe_events = probe_trace.snapshot();
    let probe_shutdowns: Vec<&str> = probe_events
        .iter()
        .filter_map(|e| e.strip_prefix("shutdown:"))
        .collect();
    assert_eq!(probe_shutdowns, vec!["p_b", "p_a"]);
    assert!(probe_events.iter().any(|e| e == "bg-stopped:p_a"));
    assert!(probe_events.iter().any(|e| e == "bg-stopped:p_b"));
    assert_eq!(publisher.current_version(), SnapshotVersion::new(1));

    // 4. AuditSink 故障拒绝提交：绝不切换快照，且逆序清理候选模块。
    audit.inject_next_failure("audit disk full");
    let audit_trace = LifecycleTrace::new();
    let cand_audit_fail = SnapshotCandidate::new(versioned_builder("v2-audit-fail", false))
        .with_module(TraceModule::new("a_a", audit_trace.clone()).provides(SVC_A))
        .with_module(
            TraceModule::new("a_b", audit_trace.clone())
                .provides(SVC_B)
                .requires(SVC_A),
        );
    let err = publisher
        .publish(cand_audit_fail)
        .await
        .expect_err("audit write failure must reject publish");
    assert!(
        matches!(err, ReloadError::AuditFailed { version, .. } if version == SnapshotVersion::new(2)),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        audit_trace.snapshot(),
        vec!["init:a_a", "init:a_b", "shutdown:a_b", "shutdown:a_a"]
    );
    assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v1-live"
    );

    // 5. 所有失败提交均未消耗版本号，后续正常发布严格成为 v2。
    let ok_handle = publisher
        .publish(SnapshotCandidate::new(versioned_builder("v2-ok", false)).with_reason("good v2"))
        .await
        .expect("healthy v2 publish must succeed");
    assert_eq!(ok_handle.version, SnapshotVersion::new(2));
    assert_eq!(ok_handle.wait_drain().await.outcome, DrainOutcome::Clean);
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v2-ok"
    );

    let final_drain = server.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
}

#[tokio::test]
async fn tcp_slow_stream_hot_reload_and_forced_drain_reclaims_leases_and_tasks() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let coop_stopped = Arc::new(AtomicBool::new(false));
    let (v1_tx, v1_rx) = mpsc::channel::<Bytes>(8);

    let config = ReloadConfig::new()
        .with_drain_timeout(Duration::from_millis(180))
        .with_force_cancel_grace(Duration::from_millis(500))
        .with_module_shutdown_timeout(Duration::from_millis(200));

    let v1_candidate = SnapshotCandidate::new(gated_stream_builder("v1-stream", v1_rx))
        .with_module(BackgroundWorkerModule {
            cooperative_stopped: Arc::clone(&coop_stopped),
        })
        .with_reason("v1 with deterministic gated stream and bg tasks");

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(v1_candidate, audit.clone(), config)
            .await
            .expect("bootstrap v1"),
    );
    let v1_snap = publisher.current_snapshot();
    assert_eq!(v1_snap.active_task_count(), 2);

    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    // 1. 客户端通过真实 TCP 连上 v1 确定性流，发送首个切换前分块并验证租约。
    let mut slow_client = TcpStream::connect(server.addr)
        .await
        .expect("connect slow stream client");
    slow_client
        .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write slow stream request");
    slow_client
        .flush()
        .await
        .expect("flush slow stream request");

    v1_tx
        .send(Bytes::from_static(b"v1-pre-switch\n"))
        .await
        .expect("emit v1 pre-switch chunk");
    let mut body_wire = read_stream_headers(&mut slow_client, "v1-stream").await;
    read_until_body_contains(&mut slow_client, &mut body_wire, b"v1-pre-switch\n").await;
    assert_eq!(
        v1_snap.active_leases(),
        1,
        "active slow stream must hold exactly 1 lease on v1"
    );

    // 2. 在 v1 慢流持续存活期间原子发布 v2。
    let handle = publisher
        .publish(
            SnapshotCandidate::new(versioned_builder("v2-fresh", false))
                .with_reason("hot switch to v2 while v1 stream active"),
        )
        .await
        .expect("publish v2 while v1 slow stream active");
    assert_eq!(handle.version, SnapshotVersion::new(2));
    assert!(
        v1_snap.is_draining(),
        "v1 must immediately enter draining state"
    );

    // 3. 新 TCP 请求立即命中 v2；此后才释放 v1 切换后分块，确定性验证旧流在排空窗口内仍存活。
    let v2_resp = send_simple(server.addr, "GET", "/version").await;
    assert_eq!(v2_resp.status, StatusCode::OK);
    assert_eq!(v2_resp.json()["label"], "v2-fresh");

    v1_tx
        .send(Bytes::from_static(b"v1-post-switch-frame\n"))
        .await
        .expect("emit deterministic post-switch v1 frame");
    read_until_body_contains(&mut slow_client, &mut body_wire, b"v1-post-switch-frame\n").await;

    // 4. 读任务绝不因 IO 错误丢弃已收字节：完整收集所有后续字节与终态错误码。
    let reader_task = tokio::spawn(async move {
        let mut trailing = Vec::new();
        let mut buf = [0u8; 1024];
        let mut io_err_kind = None;
        loop {
            match slow_client.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => trailing.extend_from_slice(&buf[..n]),
                Err(e) => {
                    io_err_kind = Some(e.kind());
                    break;
                }
            }
        }
        (trailing, io_err_kind)
    });

    let drain_report = tokio::time::timeout(Duration::from_secs(3), handle.wait_drain())
        .await
        .expect("wait_drain must finish promptly after forced cancel");
    assert_eq!(drain_report.retired_version, SnapshotVersion::new(1));
    assert_eq!(
        drain_report.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        },
        "forced drain must cancel the active slow stream and drop leases to 0"
    );
    assert!(!drain_report.module_shutdown_deferred);
    assert!(drain_report.audit_persisted);
    assert_eq!(drain_report.pending_audit_events, 0);
    assert!(v1_snap.is_force_cancelled());
    assert_eq!(v1_snap.active_leases(), 0);
    assert_eq!(v1_snap.active_task_count(), 0);
    assert!(coop_stopped.load(Ordering::Acquire));
    assert_eq!(
        drain_report.module_shutdown.task_report.completed_cleanly,
        1
    );
    assert_eq!(drain_report.module_shutdown.task_report.forced_aborted, 1);
    assert_eq!(
        drain_report.module_shutdown.task_report.aborted_tasks,
        vec!["stubborn-worker".to_owned()]
    );

    // 严格解析整个 chunked 响应体：强取消必须中止于非完整分块（无 `0\r\n\r\n` 终帧）且已收帧完整。
    let (trailing, _err_kind) = tokio::time::timeout(Duration::from_secs(2), reader_task)
        .await
        .expect("slow client read must terminate promptly after forced cancel")
        .expect("reader task join");
    body_wire.extend_from_slice(&trailing);
    match parse_chunked_body_status(&body_wire) {
        ChunkedBodyStatus::Truncated { decoded } => {
            assert_eq!(
                decoded, b"v1-pre-switch\nv1-post-switch-frame\n",
                "forced-cancelled stream must preserve pre/post-switch frames without clean 0-chunk"
            );
        }
        other => panic!(
            "forced-cancelled chunked stream must abort before 0\\r\\n\\r\\n terminator, got {other:?}"
        ),
    }

    drop(v1_tx);

    // 5. v2 继续无损服务。
    let v2_after = send_simple(server.addr, "GET", "/version").await;
    assert_eq!(v2_after.status, StatusCode::OK);
    assert_eq!(v2_after.json()["label"], "v2-fresh");

    let final_drain = server.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
}

#[tokio::test]
async fn tcp_slow_stream_natural_eof_and_peer_disconnect_drain_cleanly() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let config = ReloadConfig::new()
        .with_drain_timeout(Duration::from_secs(2))
        .with_module_shutdown_timeout(Duration::from_millis(500));

    let (v1_tx, v1_rx) = mpsc::channel::<Bytes>(8);
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(gated_stream_builder("v1-eof", v1_rx)),
            audit,
            config,
        )
        .await
        .expect("bootstrap v1"),
    );
    let v1_snap = publisher.current_snapshot();
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    // 场景 A：真正自然 EOF —— 切换后服务端发出最后带版本帧并自然关闭响应体，客户端必须收到严格 `0\r\n\r\n`。
    let mut eof_client = TcpStream::connect(server.addr).await.expect("connect");
    eof_client
        .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    eof_client.flush().await.expect("flush");

    v1_tx
        .send(Bytes::from_static(b"v1-open\n"))
        .await
        .expect("send v1-open");
    let mut eof_body_wire = read_stream_headers(&mut eof_client, "v1-eof").await;
    read_until_body_contains(&mut eof_client, &mut eof_body_wire, b"v1-open\n").await;
    assert_eq!(v1_snap.active_leases(), 1);

    let (v2_tx, v2_rx) = mpsc::channel::<Bytes>(8);
    let h2 = publisher
        .publish(SnapshotCandidate::new(gated_stream_builder(
            "v2-peer-drop",
            v2_rx,
        )))
        .await
        .expect("publish v2");
    assert!(h2.try_drain_report().is_none());
    assert_eq!(
        send_simple(server.addr, "GET", "/version").await.json()["label"],
        "v2-peer-drop"
    );

    // 切换完成后才向 v1 流产出末帧并 drop sender，促成真正自然 EOF。
    v1_tx
        .send(Bytes::from_static(b"v1-final-after-switch\n"))
        .await
        .expect("send v1 final frame");
    drop(v1_tx);

    let mut tmp = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = eof_client
                .read(&mut tmp)
                .await
                .expect("natural EOF stream must not fail with IO error");
            if n == 0 {
                break;
            }
            eof_body_wire.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("timeout waiting for natural EOF");

    assert_eq!(
        parse_chunked_body_status(&eof_body_wire),
        ChunkedBodyStatus::Complete(b"v1-open\nv1-final-after-switch\n".to_vec()),
        "natural EOF stream must emit exact HTTP/1.1 chunked 0\\r\\n\\r\\n terminator"
    );

    let r1 = tokio::time::timeout(Duration::from_secs(2), h2.wait_drain())
        .await
        .expect("natural EOF drain must finish promptly");
    assert_eq!(r1.outcome, DrainOutcome::Clean);
    assert_eq!(v1_snap.active_leases(), 0);
    assert!(!v1_snap.is_force_cancelled());

    // 场景 B：客户端对端主动断连 —— 服务端写通道感知断链后立即归零租约并 Clean 排空。
    let v2_snap = publisher.current_snapshot();
    let mut peer_client = TcpStream::connect(server.addr).await.expect("connect v2");
    peer_client
        .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write v2");
    peer_client.flush().await.expect("flush v2");

    v2_tx
        .send(Bytes::from_static(b"v2-open\n"))
        .await
        .expect("send v2-open");
    let mut peer_body_wire = read_stream_headers(&mut peer_client, "v2-peer-drop").await;
    read_until_body_contains(&mut peer_client, &mut peer_body_wire, b"v2-open\n").await;
    assert_eq!(v2_snap.active_leases(), 1);

    let h3 = publisher
        .publish(SnapshotCandidate::new(versioned_builder("v3-final", false)))
        .await
        .expect("publish v3");
    assert!(h3.try_drain_report().is_none());

    // 客户端直接断连，驱动一次写探测即可迅速释放服务端租约。
    drop(peer_client);
    let _ = v2_tx
        .send(Bytes::from_static(b"v2-probe-after-drop\n"))
        .await;

    let r2 = tokio::time::timeout(Duration::from_secs(2), h3.wait_drain())
        .await
        .expect("peer-disconnect drain must finish promptly");
    assert_eq!(r2.outcome, DrainOutcome::Clean);
    assert_eq!(v2_snap.active_leases(), 0);
    assert!(!v2_snap.is_force_cancelled());
    drop(v2_tx);

    let final_drain = server.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
}
