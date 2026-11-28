//! M2 终极边界收口回归测试（逐条覆盖 Codex 第二轮 H1–H9 与核心 Medium）。

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::body::Body;
use http::{HeaderValue, Request, Response, StatusCode, header};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::m2::{
    LifecycleTrace, NotifyShutdownModule, RunningReloadableServer, TempTestDir, TraceModule,
    versioned_builder,
};
use kastron::{
    AccessPolicy, ApiKeyMutateFuture, ApiKeyRecord, ApiKeyRevoker, ApiKeyStoreError,
    ApiKeyVerifier, ApiOk, AuditError, AuditEvent, AuditEventDraft, AuditOperation, AuditOutcome,
    AuditSequencer, AuditSink, BuildError, DrainOutcome, InMemoryApiKeyStore, InMemoryAuditSink,
    InitializedModules, JsonlFileAuditSink, KastronApp, KastronError, KastronModule, ModuleContext,
    ModuleError, ModuleFuture, ReloadConfig, ReloadError, RevocationLedger, RevokeAuditError,
    RouteSpec, ServiceContainer, ServiceKey, SnapshotCandidate, SnapshotPublisher, SnapshotVersion,
};

const SVC_PROVIDER: &[ServiceKey] = &[ServiceKey::named("polish.svc.provider")];
const SVC_CONSUMER: &[ServiceKey] = &[ServiceKey::named("polish.svc.consumer")];

/// H1：真实 TCP `101 Upgrade` 连接经 `tokio::io::split` 分离为独立读/写双任务，
/// 读任务先挂起后写任务执行写入，强排空触发时读任务绝不因 Waker 覆盖而漏唤醒。
#[tokio::test]
async fn h1_split_read_write_upgraded_connection_never_misses_force_drain_wakeup() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let reader_parked = Arc::new(Notify::new());
    let writer_wrote = Arc::new(Notify::new());
    let reader_aborted = Arc::new(AtomicBool::new(false));
    let v1_shutdown_flag = Arc::new(AtomicBool::new(false));
    let v1_shutdown_notify = Arc::new(Notify::new());

    let r_parked = Arc::clone(&reader_parked);
    let w_wrote = Arc::clone(&writer_wrote);
    let r_aborted = Arc::clone(&reader_aborted);

    let v1_builder = versioned_builder("v1-split-ws", false).route(
        RouteSpec::get("ws.split", "/ws-split", AccessPolicy::public()),
        move |mut req: axum::extract::Request| {
            let r_parked = Arc::clone(&r_parked);
            let w_wrote = Arc::clone(&w_wrote);
            let r_aborted = Arc::clone(&r_aborted);
            async move {
                let on_upgrade = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    if let Ok(upgraded) = on_upgrade.await {
                        let io = TokioIo::new(upgraded);
                        let (mut rd, mut wr) = tokio::io::split(io);
                        let r_aborted_c = Arc::clone(&r_aborted);
                        let read_task = tokio::spawn(async move {
                            let mut buf = [0u8; 64];
                            if rd.read(&mut buf).await.is_err() {
                                r_aborted_c.store(true, Ordering::Release);
                            }
                        });
                        // 让读任务先进入 `poll_read` 并登记读 Waker，再由独立写任务发起写入。
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        r_parked.notify_one();
                        let write_task = tokio::spawn(async move {
                            let _ = wr.write_all(b"server-hello").await;
                            let _ = wr.flush().await;
                            w_wrote.notify_one();
                            // 保持写半部存活直到读任务被强排空唤醒中止。
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        });
                        let _ = read_task.await;
                        write_task.abort();
                    }
                });
                let mut res = Response::new(Body::empty());
                *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                res.headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                res.headers_mut()
                    .insert(header::UPGRADE, HeaderValue::from_static("kastron-duplex"));
                res
            }
        },
    );

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(v1_builder).with_module(NotifyShutdownModule {
                name: "v1-split-mod",
                shutdown_flag: Arc::clone(&v1_shutdown_flag),
                shutdown_notify: Arc::clone(&v1_shutdown_notify),
            }),
            audit,
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_millis(120))
                .with_force_cancel_grace(Duration::from_millis(500)),
        )
        .await
        .expect("bootstrap split upgrade"),
    );
    let v1_snap = publisher.current_snapshot();
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    let mut client = TcpStream::connect(server.addr).await.expect("connect");
    client
        .write_all(
            b"GET /ws-split HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: kastron-duplex\r\n\r\n",
        )
        .await
        .expect("send upgrade");
    client.flush().await.expect("flush upgrade");

    // 读取 101 响应头及写半部发来的 "server-hello"，确保写半部已执行过 `poll_write`。
    let mut recv_buf = Vec::new();
    let mut tmp = [0u8; 256];
    tokio::time::timeout(Duration::from_secs(2), async {
        while !String::from_utf8_lossy(&recv_buf).contains("server-hello") {
            let n = client.read(&mut tmp).await.expect("read upgrade payload");
            assert!(n > 0);
            recv_buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("must receive 101 and server-hello");
    let _ = tokio::time::timeout(Duration::from_secs(1), reader_parked.notified()).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), writer_wrote.notified()).await;
    assert_eq!(v1_snap.active_leases(), 1);

    // 触发热发布强排空：挂起读任务的 Waker 绝不可被写任务覆盖，必须立即中止并归零租约。
    let h2 = publisher
        .publish(SnapshotCandidate::new(versioned_builder("v2-clean", false)))
        .await
        .expect("publish v2");
    let report = tokio::time::timeout(Duration::from_secs(3), h2.wait_drain())
        .await
        .expect("split upgraded connection must not hang on force drain");
    assert_eq!(
        report.outcome,
        DrainOutcome::TimedOutForced {
            active_at_timeout: 1,
            remaining_after_grace: 0,
        }
    );
    assert!(reader_aborted.load(Ordering::Acquire));
    assert!(v1_shutdown_flag.load(Ordering::Acquire));
    assert_eq!(v1_snap.active_leases(), 0);

    drop(client);
    let _ = server.shutdown().await;
}

/// H2：失败候选探活期间派生的 `probe_request` 响应租约尚未释放时，绝不提前调用候选模块 `on_shutdown`。
#[tokio::test]
async fn h2_failed_candidate_drains_active_probe_lease_before_module_shutdown() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let publisher = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(versioned_builder("v1", false)),
        audit,
        ReloadConfig::new()
            .with_drain_timeout(Duration::from_millis(60))
            .with_force_cancel_grace(Duration::from_millis(60)),
    )
    .await
    .expect("bootstrap");

    let cand_shutdown_flag = Arc::new(AtomicBool::new(false));
    let cand_shutdown_notify = Arc::new(Notify::new());
    let held_probe_resp = Arc::new(std::sync::Mutex::new(None));
    let held_clone = Arc::clone(&held_probe_resp);

    let cand = SnapshotCandidate::new(versioned_builder("v2-bad-probe", false))
        .with_module(NotifyShutdownModule {
            name: "cand-probe-mod",
            shutdown_flag: Arc::clone(&cand_shutdown_flag),
            shutdown_notify: Arc::clone(&cand_shutdown_notify),
        })
        .with_probe(move |snap| {
            let held = Arc::clone(&held_clone);
            Box::pin(async move {
                let req = Request::builder()
                    .uri("/version")
                    .header(header::HOST, "localhost")
                    .body(Body::empty())
                    .expect("probe req");
                let resp = snap.probe_request(req).await.expect("probe response");
                *held.lock().unwrap() = Some(resp);
                Err(KastronError::service_unavailable(
                    "probe intentionally failed",
                ))
            })
        });

    let err = publisher
        .publish(cand)
        .await
        .expect_err("probe failure must reject publish");
    assert!(matches!(err, ReloadError::ProbeFailed { .. }));

    // 探活响应体仍在持有候选快照租约，此时候选模块绝不能已被提前停机！
    assert!(
        !cand_shutdown_flag.load(Ordering::Acquire),
        "failed candidate must NOT invoke on_shutdown while probe lease is still active"
    );

    // 释放探活响应体后，延迟回收任务立即触发候选模块安全停机。
    let notified = cand_shutdown_notify.notified();
    let dropped = held_probe_resp.lock().unwrap().take();
    drop(dropped);
    tokio::time::timeout(Duration::from_secs(2), notified)
        .await
        .expect("deferred candidate module shutdown must run once probe lease drops");
    assert!(cand_shutdown_flag.load(Ordering::Acquire));

    let _ = publisher.shutdown().await;
}

/// H3：卡住的发布事务绝不阻断 `publisher.shutdown()`；`name()` panic 脱敏不杀 actor；
/// `bootstrap` 先校验非法 `max_connections` 避免 `Semaphore` panic。
#[tokio::test]
async fn h3_stuck_publish_does_not_block_shutdown_and_metadata_panic_sanitized() {
    // 1. bootstrap 超大 max_connections 必须返回 BuildError::InvalidConfig 而非 Semaphore panic。
    let bad_builder = KastronApp::builder().max_connections(usize::MAX);
    let bad_res = SnapshotPublisher::bootstrap(
        SnapshotCandidate::new(bad_builder),
        Arc::new(InMemoryAuditSink::new()),
        ReloadConfig::new(),
    )
    .await;
    assert!(matches!(
        bad_res,
        Err(ReloadError::Build(BuildError::InvalidConfig {
            field: "max_connections",
            ..
        }))
    ));

    // 2. 元信息钩子 panic 被脱敏捕获，绝不杀死 PublisherActor。
    struct PanicNameModule;
    impl KastronModule for PanicNameModule {
        fn name(&self) -> &'static str {
            panic!("secret-metadata-panic-payload");
        }
    }

    let audit = Arc::new(InMemoryAuditSink::new());
    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(versioned_builder("v1-live", false)),
            audit,
            ReloadConfig::new()
                .with_drain_timeout(Duration::from_millis(200))
                .with_module_shutdown_timeout(Duration::from_millis(300)),
        )
        .await
        .expect("bootstrap"),
    );

    let meta_err = publisher
        .publish(
            SnapshotCandidate::new(versioned_builder("v2-panic-meta", false))
                .with_module(PanicNameModule),
        )
        .await
        .expect_err("panicking name() must return sanitized error");
    assert!(matches!(
        meta_err,
        ReloadError::Module(ModuleError::MetadataPanicked { hook: "name", .. })
    ));

    // 3. 卡住的候选 `on_init` 期间调用 `shutdown()`：必须立刻抢占停机且回滚已启动的前置模块！
    let trace = LifecycleTrace::new();
    let init_entered = Arc::new(Notify::new());
    let never_release = Arc::new(Notify::new());
    let stuck_cand = SnapshotCandidate::new(versioned_builder("v2-stuck", false))
        .with_module(
            TraceModule::new("pre_mod", trace.clone())
                .provides(SVC_PROVIDER)
                .with_bg_task(),
        )
        .with_module(
            TraceModule::new("stuck_mod", trace.clone())
                .provides(SVC_CONSUMER)
                .requires(SVC_PROVIDER)
                .with_init_gate(Arc::clone(&init_entered), Arc::clone(&never_release)),
        );

    let pub_for_publish = Arc::clone(&publisher);
    let publish_task = tokio::spawn(async move { pub_for_publish.publish(stuck_cand).await });
    tokio::time::timeout(Duration::from_secs(2), init_entered.notified())
        .await
        .expect("stuck_mod must enter on_init");

    let sd_started = Instant::now();
    let sd_report = tokio::time::timeout(Duration::from_secs(2), publisher.shutdown())
        .await
        .expect("shutdown() must NOT be blocked by stuck publish");
    assert!(sd_started.elapsed() < Duration::from_secs(1));
    assert_eq!(sd_report.retired_version, SnapshotVersion::new(1));
    assert_eq!(sd_report.outcome, DrainOutcome::Clean);

    let pub_res = tokio::time::timeout(Duration::from_secs(2), publish_task)
        .await
        .expect("publish task must finish promptly")
        .expect("publish join");
    assert!(matches!(pub_res, Err(ReloadError::PublisherShuttingDown)));

    // 被抢占取消的发布仍必须逆序清理已初始化的 `pre_mod`。
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if trace.snapshot().iter().any(|e| e == "shutdown:pre_mod") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancelled stuck publish must still roll back pre_mod");
}

/// H4：消费方存在未退出 `stuck_tasks` 时，逆拓扑停机必须跳过其依赖提供方的 `on_shutdown` 并明确汇报。
#[tokio::test]
async fn h4_stuck_dependent_task_skips_provider_shutdown_and_reports_it() {
    struct ProviderMod(Arc<AtomicBool>);
    impl KastronModule for ProviderMod {
        fn name(&self) -> &'static str {
            "provider_db"
        }
        fn provides(&self) -> &'static [ServiceKey] {
            SVC_PROVIDER
        }
        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            Box::pin(async move {
                ctx.services()
                    .register(SVC_PROVIDER[0], Arc::new("db-pool".to_owned()))
                    .map_err(|e| KastronError::internal(e.to_string()))
            })
        }
        fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let flag = Arc::clone(&self.0);
            Box::pin(async move {
                flag.store(true, Ordering::Release);
                Ok(())
            })
        }
    }

    struct StuckConsumerMod {
        release_blocker: Arc<std::sync::atomic::AtomicBool>,
    }
    impl KastronModule for StuckConsumerMod {
        fn name(&self) -> &'static str {
            "consumer_worker"
        }
        fn requires(&self) -> &'static [ServiceKey] {
            SVC_PROVIDER
        }
        fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            let rel = Arc::clone(&self.release_blocker);
            Box::pin(async move {
                ctx.spawn_blocking_task("stuck_blocking_job", move |_sig| {
                    while !rel.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                })
                .map_err(|e| KastronError::internal(e.to_string()))
            })
        }
    }

    let provider_shutdown = Arc::new(AtomicBool::new(false));
    let release_blocker = Arc::new(AtomicBool::new(false));
    let mods: Vec<Arc<dyn KastronModule>> = vec![
        Arc::new(ProviderMod(Arc::clone(&provider_shutdown))),
        Arc::new(StuckConsumerMod {
            release_blocker: Arc::clone(&release_blocker),
        }),
    ];
    let initialized = InitializedModules::initialize(
        1,
        mods,
        ServiceContainer::new(),
        Duration::from_millis(200),
    )
    .await
    .expect("initialize modules");

    let report = initialized.shutdown(Duration::from_millis(80)).await;
    release_blocker.store(true, Ordering::Release);

    assert!(
        report
            .task_report
            .stuck_tasks
            .contains(&"stuck_blocking_job".to_owned()),
        "stuck blocking task must be reported: {:?}",
        report.task_report
    );
    assert_eq!(
        report.skipped_due_to_stuck_dependents,
        vec!["provider_db".to_owned()],
        "provider_db must be skipped while dependent has stuck_tasks"
    );
    assert!(
        !provider_shutdown.load(Ordering::Acquire),
        "provider_db::on_shutdown must NOT be invoked while consumer stuck_tasks are still running"
    );
    assert!(!report.is_clean());
    assert!(!report.shutdown_task_panicked);
}

/// H6 & H7：硬链接双开拒为 `DuplicateWriter`、`open_and_recover_with_limits` 校验上限关系、
/// `recover_and_verify` 发现损坏立即隔离写者。
#[tokio::test]
async fn h6_h7_hardlink_duplicate_writer_limits_and_recover_quarantine() {
    let dir = TempTestDir::new("h6_h7_polish");
    let primary = dir.join("audit.jsonl");
    let hardlink = dir.join("audit_hardlink.jsonl");

    // 1. max_event_bytes > max_recovery_line_bytes 必须在打开时拒绝，消除自损路径。
    let bad_lim = JsonlFileAuditSink::open_and_recover_with_limits(&primary, 4096, 1024).await;
    assert!(bad_lim.is_err());

    let (sink, report) = JsonlFileAuditSink::open_and_recover(&primary)
        .await
        .expect("open primary");
    assert!(report.is_clean());

    // 2. 创建指向同一底层文件的硬链接并尝试双开：OS 独占锁必须拦截为 DuplicateWriter。
    std::fs::hard_link(&primary, &hardlink).expect("create hard link");
    let dup = JsonlFileAuditSink::open_and_recover(&hardlink).await;
    assert!(
        matches!(dup, Err(AuditError::DuplicateWriter { .. })),
        "hardlink double-open must fail with DuplicateWriter, got {dup:?}"
    );

    // 3. 写入合法事件后外部追加坏尾，调用 recover_and_verify() 必须立即隔离写者阻断后续追加。
    sink.append(AuditEvent::new(
        1,
        AuditOperation::Publish,
        "snapshot:v1",
        AuditOutcome::Committed,
    ))
    .await
    .expect("append seq 1");
    {
        let mut f = OpenOptions::new().append(true).open(&primary).unwrap();
        f.write_all(b"{\"broken\": ").unwrap();
        f.sync_data().unwrap();
    }
    let verify_rep = sink.recover_and_verify().await.expect("recover_and_verify");
    assert!(verify_rep.has_corrupted_tail());
    assert!(
        sink.is_quarantined(),
        "recover_and_verify detecting corruption must immediately quarantine active writer"
    );
    let blocked = sink
        .append(AuditEvent::new(
            2,
            AuditOperation::Publish,
            "snapshot:v2",
            AuditOutcome::Committed,
        ))
        .await;
    assert!(matches!(blocked, Err(AuditError::Quarantined { .. })));

    // 4. 在 Tokio 运行时上 drop sink 后重开同一路径（硬链接或原路径）可无缝衔接不阻塞也不报错。
    drop(sink);
    let (reopened, _) = JsonlFileAuditSink::open_and_recover(&hardlink)
        .await
        .expect("reopen via hardlink after drop must succeed");
    let repaired = reopened
        .truncate_corrupted_tail()
        .await
        .expect("truncate bad tail");
    assert!(repaired.is_clean());
    drop(reopened);
}

/// H8：墓碑写入与待补审计原子同步（存储报错区分 `RevokedInLedgerButStoreFailed`）、
/// 超长原因/极小上限自动截断降级绝不永久阻塞队头。
#[tokio::test]
async fn h8_atomic_tombstone_audit_enqueue_and_oversized_reason_never_blocks_queue() {
    struct FailingRevoker;
    impl ApiKeyRevoker for FailingRevoker {
        fn revoke_key<'a>(&'a self, _key_id: &'a str) -> ApiKeyMutateFuture<'a> {
            Box::pin(async { Err(ApiKeyStoreError::new("backing db down")) })
        }
    }

    let dir = TempTestDir::new("h8_oversized");
    let log_path = dir.join("tiny_audit.jsonl");
    // 故意设置极小单条上限（256 字节）验证超长 reason 降级落盘绝不卡死后续发布！
    let (file_sink, _) = JsonlFileAuditSink::open_and_recover_with_limits(&log_path, 256, 256)
        .await
        .expect("open tiny sink");
    let sequencer = Arc::new(AuditSequencer::new(Arc::new(file_sink), 0));

    let publisher = SnapshotPublisher::bootstrap_with_sequencer(
        SnapshotCandidate::new(versioned_builder("v1", false)),
        Arc::clone(&sequencer),
        ReloadConfig::new(),
    )
    .await
    .expect("bootstrap");

    // 1. 底层存储报错 + 传入 10 KiB 超长 reason：
    //    墓碑必须已生效、待补记录已同步入队并经降级成功落盘（不卡死队头），返回 RevokedInLedgerButStoreFailed。
    let huge_reason = "紧急吊销原因-".repeat(1500);
    let revoke_err = publisher
        .revoke_api_key(
            "api_key",
            &FailingRevoker,
            "k_broken_store",
            Some(huge_reason),
        )
        .await
        .expect_err("store error must be surfaced explicitly");
    assert!(matches!(
        revoke_err,
        RevokeAuditError::RevokedInLedgerButStoreFailed { .. }
    ));
    assert!(
        publisher
            .revocation_ledger()
            .is_key_id_revoked("api_key", "k_broken_store"),
        "tombstone must remain enforced in shared ledger despite store failure"
    );
    assert_eq!(
        publisher.pending_audit_count(),
        0,
        "oversized revocation reason must degrade cleanly and flush without poisoning queue head"
    );

    // 2. 随后发布 v2 必须畅通无阻（绝不被队头 EventTooLarge 永久阻塞），且等待 v1 排空收尾避免后台并发冲刷干扰。
    let h2 = publisher
        .publish(SnapshotCandidate::new(versioned_builder("v2", false)))
        .await
        .expect("subsequent publish must NOT be blocked by oversized prior audit event");
    assert_eq!(h2.version, SnapshotVersion::new(2));
    let drain_v1 = h2.wait_drain().await;
    assert_eq!(drain_v1.outcome, DrainOutcome::Clean);

    // 3. 验证直接 enqueue_pending 含中文多字节超长 reason 的 UTF-8 安全截断并正常降级落盘。
    let utf8_draft = AuditEventDraft::new(
        AuditOperation::Revoke,
        "api_key:utf8_test",
        AuditOutcome::Committed,
    )
    .with_reason("中".repeat(5000));
    sequencer.enqueue_pending(utf8_draft);
    let flushed = sequencer
        .flush_pending()
        .await
        .expect("utf8 oversized pending record must flush");
    assert_eq!(flushed.len(), 1);
    assert_eq!(sequencer.pending_count(), 0);

    let _ = publisher.shutdown().await;
    drop(publisher);
    drop(sequencer);
}

/// H9：`key_id` 与 `subject` 命名空间严格隔离防同名误伤；路由注册 scheme 与验证器内部别名不一致时仍强制 401；
/// `ApiKeyVerifier::with_revocation_ledger` 独立生效。
#[tokio::test]
async fn h9_namespace_isolation_and_scheme_alias_enforcement() {
    let store = Arc::new(InMemoryApiKeyStore::new());
    // 密钥 A：key_id = "shared_token_id", subject = "alice"
    store
        .insert(
            ApiKeyRecord::from_secret("shared_token_id", "secret_a_high_entropy")
                .with_subject("alice"),
        )
        .expect("insert key A");
    // 密钥 B：key_id = "k_other", subject 碰巧与密钥 A 的 key_id 同名 = "shared_token_id"！
    store
        .insert(
            ApiKeyRecord::from_secret("k_other", "secret_b_high_entropy")
                .with_subject("shared_token_id"),
        )
        .expect("insert key B");

    // 故意让路由注册 scheme ("prod_api") 与验证器内部 scheme_name ("internal_alias") 不一致！
    let verifier = ApiKeyVerifier::from_shared_store("internal_alias", Arc::clone(&store));
    let v1_builder = KastronApp::builder()
        .auth_verifier("prod_api", verifier)
        .route(
            RouteSpec::get(
                "secret.data",
                "/secret",
                AccessPolicy::protected("prod_api"),
            ),
            || async { ApiOk::new(json!({ "ok": true })) },
        );

    let publisher = Arc::new(
        SnapshotPublisher::bootstrap(
            SnapshotCandidate::new(v1_builder),
            Arc::new(InMemoryAuditSink::new()),
            ReloadConfig::new(),
        )
        .await
        .expect("bootstrap"),
    );
    let server = RunningReloadableServer::spawn(Arc::clone(&publisher)).await;

    let call_with_key = |token: &str| {
        let addr = server.addr;
        let token = token.to_owned();
        async move {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            let raw = format!(
                "GET /secret HTTP/1.1\r\nHost: localhost\r\nX-API-Key: {token}\r\nConnection: close\r\n\r\n"
            );
            tcp.write_all(raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            tcp.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf).into_owned();
            if text.starts_with("HTTP/1.1 200") {
                StatusCode::OK
            } else if text.starts_with("HTTP/1.1 401") {
                StatusCode::UNAUTHORIZED
            } else {
                panic!("unexpected status: {text}");
            }
        }
    };

    assert_eq!(
        call_with_key("shared_token_id.secret_a_high_entropy").await,
        StatusCode::OK
    );
    assert_eq!(
        call_with_key("k_other.secret_b_high_entropy").await,
        StatusCode::OK
    );

    // 仅按路由注册名 "prod_api" 写入 key_id="shared_token_id" 墓碑（不改底层 store，直接模拟别名+新存储场景）。
    publisher
        .revocation_ledger()
        .revoke_key_id("prod_api", "shared_token_id");

    // 1. 尽管验证器产出 caller.scheme() == "internal_alias"，按路由注册 scheme "prod_api" 吊销仍必须强制 401！
    assert_eq!(
        call_with_key("shared_token_id.secret_a_high_entropy").await,
        StatusCode::UNAUTHORIZED,
        "revoking under route-registered scheme must block even when verifier uses internal alias"
    );

    // 2. 密钥 B 的 subject 碰巧等于 "shared_token_id"，但因为 key_id 与 subject 命名空间分离，绝不能误伤！
    assert_eq!(
        call_with_key("k_other.secret_b_high_entropy").await,
        StatusCode::OK,
        "revoking key_id must NEVER collateral-block another valid key whose subject happens to match"
    );

    // 3. 验证独立 ApiKeyVerifier::with_revocation_ledger 同时拦截共享 key_id 与 subject 墓碑。
    let standalone_ledger = RevocationLedger::new();
    standalone_ledger.revoke_key_id("standalone_api", "k_other");
    standalone_ledger.revoke_subject("standalone_api", "alice");
    let standalone_app = KastronApp::builder()
        .auth_verifier(
            "standalone_api",
            ApiKeyVerifier::from_shared_store("standalone_api", Arc::clone(&store))
                .with_revocation_ledger(standalone_ledger),
        )
        .route(
            RouteSpec::get(
                "standalone",
                "/standalone",
                AccessPolicy::protected("standalone_api"),
            ),
            || async { ApiOk::new(json!({ "ok": true })) },
        )
        .build()
        .expect("build standalone app");
    for token in [
        "k_other.secret_b_high_entropy",
        "shared_token_id.secret_a_high_entropy",
    ] {
        let req = Request::builder()
            .uri("/standalone")
            .header(header::HOST, "localhost")
            .header("x-api-key", token)
            .body(Body::empty())
            .unwrap();
        let res = tower::ServiceExt::oneshot(standalone_app.clone().into_service(), req)
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "standalone verifier must block both key_id and subject tombstones for {token}"
        );
    }

    let _ = server.shutdown().await;
}
