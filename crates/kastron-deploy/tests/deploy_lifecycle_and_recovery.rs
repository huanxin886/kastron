//! D2：C3 失败回执幂等与防歧义（含淘汰历史与过期授权回执查询）、探活期间密钥吊销阻断、
//! Barrier 并发切流零 502、在途请求被 Stop 主动取消、重启保留能力收窄不扩权、
//! 磁盘崩溃恢复与隔离态落盘二次重启不再重试全链路验收测试。

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use kastron_deploy::{
    CommitPhase, DeployAction, DeployAgent, DeployAgentConfig, DeployError, DeployOutcome,
    DeployRequest, DeploymentScope, ModuleRuntimeState, PendingDeployRecord, RequestedCapabilities,
    ScopeJournalState,
};
use kastron_plugin_wasm::{
    HostHttpRequest, HostHttpResponse, HostIoError, HostIoFuture, HostIoProvider,
    NoopHostIoProvider, WasmInvokeInput,
};
use tokio::sync::{Barrier, Notify};

use common::{
    DEFAULT_ENV, DEFAULT_MODULE_ID, DEFAULT_NODE_GROUP, TestTrustSuite, host_kv_get_component,
    host_log_component, infinite_loop_component, make_atomic_clock, now_unix_secs,
    spawn_test_agent, spawn_test_agent_with_host_io, static_status_component,
};

/// 用于确定性测试：记录每次 KV 访问并可按特定 key 在探活或业务中暂停等待外部信号。
struct CoordinatedKvProvider {
    hits: Arc<AtomicUsize>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    pause_on_key: String,
    value: Bytes,
}

impl HostIoProvider for CoordinatedKvProvider {
    fn kv_get<'a>(
        &'a self,
        key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        let should_pause = key == self.pause_on_key;
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        let val = self.value.clone();
        Box::pin(async move {
            if should_pause {
                entered.notify_waiters();
                release.notified().await;
            }
            Ok(Some(val))
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async { Err(HostIoError::UpstreamFailed("unused".to_string())) })
    }
}

/// 用于带 `Barrier` 的并发切流测试：到达屏障后等待主协程完成切流再释放。
struct BarrierKvProvider {
    barrier: Arc<Barrier>,
    value: Bytes,
}

impl HostIoProvider for BarrierKvProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let barrier = Arc::clone(&self.barrier);
        let val = self.value.clone();
        Box::pin(async move {
            barrier.wait().await;
            Ok(Some(val))
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async { Err(HostIoError::UpstreamFailed("unused".to_string())) })
    }
}

#[tokio::test]
async fn d2_c3_probe_failure_idempotency_equivocation_evicted_history_and_expired_receipt() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let now = now_unix_secs();
    let (clock_ts, clock_fn) = make_atomic_clock(now);

    let probe_hits = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CoordinatedKvProvider {
        hits: Arc::clone(&probe_hits),
        entered: Arc::new(Notify::new()),
        release: Arc::new(Notify::new()),
        pause_on_key: "never".to_string(),
        value: Bytes::from_static(b"kv-ok"),
    });

    // `max_committed_history = 2` 用于验证历史回执缓存淘汰后 `seen_seq_digests` 仍精确拒 `SequenceEquivocation`。
    let cfg = DeployAgentConfig::default()
        .with_probe_timeout(Duration::from_millis(250))
        .with_max_committed_history(2)
        .with_clock(clock_fn);
    let (_dir, agent) = spawn_test_agent_with_host_io(&suite, ceiling, provider, cfg).await;
    let scope = suite.default_scope();

    // 1. seq=1: 激活 v1 成功。
    let wasm_v1 = static_status_component(200, "service-v1");
    let m1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm_v1, now);
    let req1 = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(
            scope.clone(),
            1,
            TestTrustSuite::activate_action(&m1),
            now,
        )),
        suite.sign_manifest(m1.clone()),
        wasm_v1,
    );
    let r1 = agent.apply_deploy(req1.clone()).await.expect("activate v1");
    assert_eq!(r1.outcome, DeployOutcome::Succeeded);

    // 2. seq=2: 探活返回 403（读未授权 KV 键）失败 -> 落盘 RolledBack，在线 v1 零中断！
    let wasm_probe_fail = host_kv_get_component("tenant/a/probe-check", 1, false);
    let mut m_fail = suite.build_manifest(DEFAULT_MODULE_ID, "2.0.0-bad", &wasm_probe_fail, now);
    m_fail.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    let mut act_fail = TestTrustSuite::activate_action(&m_fail);
    if let DeployAction::Activate {
        ref mut probe_expected_status,
        ..
    } = act_fail
    {
        *probe_expected_status = 204; // 实际返 200，期望 204 -> 探活失败
    }
    let req_fail = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(scope.clone(), 2, act_fail, now)),
        suite.sign_manifest(m_fail),
        wasm_probe_fail,
    );
    let err = agent
        .apply_deploy(req_fail.clone())
        .await
        .expect_err("probe status mismatch must fail");
    assert!(matches!(err, DeployError::ProbeFailed(_)));
    assert_eq!(probe_hits.load(Ordering::SeqCst), 1);

    // 同授权重试 seq=2 -> 幂等返回已持久化的 `DeployOutcome::RolledBack` 回执，绝不重跑探活！
    let retry_fail = agent
        .apply_deploy(req_fail)
        .await
        .expect("idempotent retry of failed seq returns persisted RolledBack receipt");
    assert!(matches!(
        retry_fail.outcome,
        DeployOutcome::RolledBack { .. }
    ));
    assert!(matches!(
        retry_fail.resulting_state,
        ModuleRuntimeState::Running { deploy_seq: 1, .. }
    ));
    assert_eq!(
        probe_hits.load(Ordering::SeqCst),
        1,
        "idempotent retry must NOT re-execute probe"
    );

    // 同序号 seq=2 换不同授权 -> 即使原 seq=2 是失败回滚，仍必须硬拒 `SequenceEquivocation`！
    let equiv_seq2 = DeployRequest::stop(suite.sign_auth(suite.build_auth(
        scope.clone(),
        2,
        DeployAction::Stop {},
        now,
    )));
    assert!(matches!(
        agent.apply_deploy(equiv_seq2).await,
        Err(DeployError::SequenceEquivocation { deploy_seq: 2, .. })
    ));

    // 3. seq=3 & seq=4 推进历史窗口（max_committed_history=2 淘汰 seq=1 回执缓存），
    //    随后发 seq=1 异授权 -> 必须仍返 `SequenceEquivocation` 而非退化为 `SequenceReplay`！
    let wasm_v2 = static_status_component(200, "service-v2");
    let m2 = suite.build_manifest(DEFAULT_MODULE_ID, "2.0.0", &wasm_v2, now);
    let req3 = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(
            scope.clone(),
            3,
            TestTrustSuite::activate_action(&m2),
            now,
        )),
        suite.sign_manifest(m2.clone()),
        wasm_v2,
    );
    let r3 = agent
        .apply_deploy(req3.clone())
        .await
        .expect("activate v2 seq=3");
    assert_eq!(r3.outcome, DeployOutcome::Succeeded);

    let req4 = DeployRequest::rollback(suite.sign_auth(suite.build_auth(
        scope.clone(),
        4,
        TestTrustSuite::rollback_action(&m1),
        now,
    )));
    agent.apply_deploy(req4).await.expect("rollback v1 seq=4");

    let evicted_equiv = DeployRequest::stop(suite.sign_auth(suite.build_auth(
        scope.clone(),
        1,
        DeployAction::Stop {},
        now,
    )));
    assert!(matches!(
        agent.apply_deploy(evicted_equiv).await,
        Err(DeployError::SequenceEquivocation { deploy_seq: 1, .. })
    ));

    // 4. 推进时钟使 seq=3 授权过期（超过 expires_at + 1000s）-> 重试已提交的 seq=3 授权仍幂等返回原回执！
    clock_ts.store(now + 10_000, Ordering::SeqCst);
    let expired_retry = agent
        .apply_deploy(req3)
        .await
        .expect("expired committed authorization still returns idempotent receipt");
    assert_eq!(expired_retry, r3);
}

#[tokio::test]
async fn d2_key_revocation_during_paused_probe_blocks_commit_and_keeps_v1_alive() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let now = now_unix_secs();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let provider = Arc::new(CoordinatedKvProvider {
        hits: Arc::new(AtomicUsize::new(0)),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        pause_on_key: "tenant/a/probe-gate".to_string(),
        value: Bytes::from_static(b"ok"),
    });
    let (_dir, agent) = spawn_test_agent_with_host_io(
        &suite,
        ceiling,
        provider,
        DeployAgentConfig::default().with_probe_timeout(Duration::from_secs(5)),
    )
    .await;
    let agent = Arc::new(agent);
    let scope = suite.default_scope();

    // seq=1: v1 由 pub_keys [1, 2] 签名并上线。
    let wasm_v1 = static_status_component(200, "live-v1");
    let m1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm_v1, now);
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope.clone(),
                1,
                TestTrustSuite::activate_action(&m1),
                now,
            )),
            suite.sign_manifest_with(m1, &[1, 2]),
            wasm_v1,
        ))
        .await
        .expect("activate v1");

    // seq=2: 候选 v2 由 pub_keys [0, 1] 签名，其探活会进入 `tenant/a/probe-gate` 并暂停等待。
    let wasm_v2 = host_kv_get_component("tenant/a/probe-gate", 1, false);
    let mut m2 = suite.build_manifest(DEFAULT_MODULE_ID, "2.0.0", &wasm_v2, now);
    m2.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    let req_v2 = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(
            scope.clone(),
            2,
            TestTrustSuite::activate_action(&m2),
            now,
        )),
        suite.sign_manifest_with(m2, &[0, 1]),
        wasm_v2,
    );

    let agent_deploy = Arc::clone(&agent);
    let deploy_task = tokio::spawn(async move { agent_deploy.apply_deploy(req_v2).await });

    // 等待候选探活真正运行中 -> 吊销 pub[0] -> 放行探活返回 200 -> 提交前 `trust_epoch` 复检必须阻断切流！
    entered.notified().await;
    agent.revoke_key(suite.pub_key_id(0));
    release.notify_waiters();

    let deploy_err = deploy_task
        .await
        .expect("deploy task join")
        .expect_err("revocation during probe must block activation");
    assert!(matches!(
        deploy_err,
        DeployError::SignatureVerificationFailed(_)
    ));

    // 在线旧代 v1 100% 零中断。
    let out = agent
        .invoke_module(&scope, WasmInvokeInput::new("GET", "/api"))
        .await
        .expect("v1 still serving");
    assert_eq!(out.body.as_ref(), b"live-v1");
}

#[tokio::test]
async fn d2_concurrent_cutover_with_barrier_zero_502_and_stop_cancels_inflight() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let now = now_unix_secs();

    // 3 个并发旧代业务请求 + 1 个主控协程同步屏障。
    let inflight_count = 3usize;
    let barrier = Arc::new(Barrier::new(inflight_count + 1));
    let provider = Arc::new(BarrierKvProvider {
        barrier: Arc::clone(&barrier),
        value: Bytes::from_static(b"v1-inflight-ok"),
    });
    let (_dir, agent) =
        spawn_test_agent_with_host_io(&suite, ceiling, provider, DeployAgentConfig::default())
            .await;
    let agent = Arc::new(agent);
    let scope = suite.default_scope();

    // seq=1: v1（探活空体直接 200，业务非空体访问 KV 并在 Barrier 等待）。
    let wasm_v1 = host_kv_get_component("tenant/a/hold", 1, true);
    let mut m1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm_v1, now);
    m1.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope.clone(),
                1,
                TestTrustSuite::activate_action(&m1),
                now,
            )),
            suite.sign_manifest(m1),
            wasm_v1,
        ))
        .await
        .expect("activate v1");

    // 发起 3 个并行在途请求，全部停留在旧代 `ActiveGeneration` 内执行中。
    let mut handles = Vec::new();
    for _ in 0..inflight_count {
        let a = Arc::clone(&agent);
        let s = scope.clone();
        handles.push(tokio::spawn(async move {
            a.invoke_module(
                &s,
                WasmInvokeInput::new("POST", "/work").with_body(Bytes::from_static(b"go")),
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 并发切流到 v2（静态返回 "v2-fresh"），替换 `active_slots` 并释放旧槽位引用。
    let wasm_v2 = static_status_component(200, "v2-fresh");
    let m2 = suite.build_manifest(DEFAULT_MODULE_ID, "2.0.0", &wasm_v2, now);
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope.clone(),
                2,
                TestTrustSuite::activate_action(&m2),
                now,
            )),
            suite.sign_manifest(m2),
            wasm_v2,
        ))
        .await
        .expect("cutover to v2");

    // 释放屏障 -> 3 个已在旧代执行的在途请求必须全部 200 完成，绝无 502/PluginNotFound！
    barrier.wait().await;
    for h in handles {
        let out = h
            .await
            .expect("join inflight")
            .expect("inflight request must complete without 502");
        assert_eq!(out.status.as_u16(), 200);
        assert_eq!(out.body.as_ref(), b"v1-inflight-ok");
    }

    // 新请求立刻命中 v2。
    let out_v2 = agent
        .invoke_module(&scope, WasmInvokeInput::new("GET", "/work"))
        .await
        .expect("new request hits v2");
    assert_eq!(out_v2.body.as_ref(), b"v2-fresh");

    // 独立作用域验证：正在执行死循环/长请求的代际收到双签 `Stop {}` 后毫秒级主动取消在途请求！
    let scope_stop = DeploymentScope::new(DEFAULT_ENV, DEFAULT_NODE_GROUP, "stop-mod").unwrap();
    let entered = Arc::new(Notify::new());
    let never_release = Arc::new(Notify::new());
    let stop_provider = Arc::new(CoordinatedKvProvider {
        hits: Arc::new(AtomicUsize::new(0)),
        entered: Arc::clone(&entered),
        release: never_release,
        pause_on_key: "tenant/a/hang".to_string(),
        value: Bytes::from_static(b"never"),
    });
    let (_dir2, stop_agent) = spawn_test_agent_with_host_io(
        &suite,
        suite.default_ceiling(),
        stop_provider,
        DeployAgentConfig::default(),
    )
    .await;
    let stop_agent = Arc::new(stop_agent);
    let wasm_slow = host_kv_get_component("tenant/a/hang", 1, true);
    let mut m_slow = suite.build_manifest("stop-mod", "1.0.0", &wasm_slow, now);
    m_slow.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    m_slow.requested_limits.max_invocation_timeout_ms = 5_000;
    stop_agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope_stop.clone(),
                1,
                TestTrustSuite::activate_action(&m_slow),
                now,
            )),
            suite.sign_manifest(m_slow),
            wasm_slow,
        ))
        .await
        .expect("activate stop-mod");

    let sa = Arc::clone(&stop_agent);
    let ss = scope_stop.clone();
    let inflight = tokio::spawn(async move {
        sa.invoke_module(
            &ss,
            WasmInvokeInput::new("POST", "/hang").with_body(Bytes::from_static(b"1")),
        )
        .await
    });
    entered.notified().await;

    let started_stop = tokio::time::Instant::now();
    stop_agent
        .apply_deploy(DeployRequest::stop(suite.sign_auth(suite.build_auth(
            scope_stop.clone(),
            2,
            DeployAction::Stop {},
            now,
        ))))
        .await
        .expect("stop succeeded");
    let cancel_res = tokio::time::timeout(Duration::from_secs(1), inflight)
        .await
        .expect("in-flight request must be cancelled promptly on Stop")
        .expect("join inflight");
    assert!(cancel_res.is_err());
    assert!(started_stop.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn d2_restart_preserves_narrowed_capabilities_crash_recovery_and_persistent_quarantine() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let dir = tempfile::tempdir().expect("tempdir");
    let now = now_unix_secs();
    let scope = suite.default_scope();

    // 构造允许 log 的清单（ceiling 也允许 log），但部署授权 `effective_capabilities` 收窄关闭 `allow_log = false`！
    let wasm_log = host_log_component(1);
    let mut m1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm_log, now);
    m1.requested_capabilities.allow_log = true;
    let mut auth1 = suite.build_auth(scope.clone(), 1, TestTrustSuite::activate_action(&m1), now);
    auth1.effective_capabilities = Some(RequestedCapabilities::deny_all());

    {
        let (agent, _) = DeployAgent::open_and_recover(
            dir.path(),
            suite.trust_root(),
            ceiling.clone(),
            Arc::new(NoopHostIoProvider),
            DeployAgentConfig::default(),
        )
        .await
        .unwrap();
        agent
            .apply_deploy(DeployRequest::activate(
                suite.sign_auth(auth1),
                suite.sign_manifest(m1.clone()),
                wasm_log,
            ))
            .await
            .expect("activate with narrowed allow_log=false");

        let out = agent
            .invoke_module(
                &scope,
                WasmInvokeInput::new("POST", "/log").with_body(Bytes::from_static(b"1")),
            )
            .await
            .unwrap();
        assert_eq!(
            out.status.as_u16(),
            403,
            "narrowed allow_log=false must deny log"
        );
    }

    // 注入真实磁盘崩溃现场（孤儿暂存文件 + 未提交 `in_progress` seq=2）并重启恢复。
    let orphan = dir
        .path()
        .join("staging")
        .join("stage-crash-orphan.wasm.tmp");
    fs::write(&orphan, b"partial-bytes").unwrap();
    let scope_file = dir
        .path()
        .join("scopes")
        .join(format!("{}.json", scope.storage_key()));
    let mut st: ScopeJournalState =
        serde_json::from_slice(&fs::read(&scope_file).unwrap()).unwrap();
    let prev = st.module_state.clone();
    st.in_progress = Some(PendingDeployRecord {
        deploy_seq: 2,
        auth_digest_hex: "bb".repeat(32),
        action: DeployAction::Stop {},
        phase: CommitPhase::Verified,
        previous_state: prev,
        started_at_unix_secs: now,
    });
    fs::write(&scope_file, serde_json::to_vec_pretty(&st).unwrap()).unwrap();

    // 重启恢复：清理孤儿文件、归档中止事务，并断言恢复后**依然保持 allow_log=false（绝不扩权）**！
    {
        let (agent, summary) = DeployAgent::open_and_recover(
            dir.path(),
            suite.trust_root(),
            ceiling.clone(),
            Arc::new(NoopHostIoProvider),
            DeployAgentConfig::default(),
        )
        .await
        .expect("crash recovery");
        assert!(!orphan.exists());
        assert_eq!(summary.journal_report.cleaned_staging_files, 1);
        assert_eq!(summary.journal_report.rolled_back_transactions.len(), 1);
        assert_eq!(summary.restored_scopes, vec![scope.clone()]);

        let out = agent
            .invoke_module(
                &scope,
                WasmInvokeInput::new("POST", "/log").with_body(Bytes::from_static(b"1")),
            )
            .await
            .unwrap();
        assert_eq!(
            out.status.as_u16(),
            403,
            "restart MUST preserve narrowed allow_log=false and never widen to manifest"
        );
    }

    // 离线吊销部署授权者密钥 auth[0] -> 首次重启必须隔离并落盘 `ModuleRuntimeState::Quarantined`！
    let mut revoked_trust = suite.trust_root();
    revoked_trust.revoke_key(suite.auth_key_id(0));
    {
        let (agent, summary) = DeployAgent::open_and_recover(
            dir.path(),
            revoked_trust.clone(),
            ceiling.clone(),
            Arc::new(NoopHostIoProvider),
            DeployAgentConfig::default(),
        )
        .await
        .expect("offline authorizer revocation quarantine");
        assert!(summary.restored_scopes.is_empty());
        assert_eq!(summary.quarantined_scopes.len(), 1);
        assert!(!agent.is_scope_active(&scope));

        let persisted = agent.journal().load_scope(&scope).unwrap();
        assert!(matches!(
            persisted.module_state,
            ModuleRuntimeState::Quarantined { .. }
        ));
    }

    // 二次重启：由于隔离态已持久化落盘，不再重复尝试启动该 scope！
    {
        let (_agent, summary2) = DeployAgent::open_and_recover(
            dir.path(),
            revoked_trust,
            ceiling,
            Arc::new(NoopHostIoProvider),
            DeployAgentConfig::default(),
        )
        .await
        .expect("second restart after persistent quarantine");
        assert!(summary2.journal_report.running_scopes.is_empty());
        assert!(summary2.restored_scopes.is_empty());
        assert!(summary2.quarantined_scopes.is_empty());
    }
}

#[tokio::test]
async fn d2_remote_signed_stop_start_and_rollback_action_constraints() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let (_dir, agent) = spawn_test_agent(&suite, ceiling, DeployAgentConfig::default()).await;
    let now = now_unix_secs();
    let scope = suite.default_scope();
    let wasm = static_status_component(200, "stoppable-v1");
    let m1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm, now);

    // seq=1: Activate
    agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope.clone(),
                1,
                TestTrustSuite::activate_action(&m1),
                now,
            )),
            suite.sign_manifest(m1.clone()),
            wasm.clone(),
        ))
        .await
        .expect("activate");

    // seq=2: Stop -> 保留 last_artifact/last_manifest 供后续 Start 使用。
    let stop_rec = agent
        .apply_deploy(DeployRequest::stop(suite.sign_auth(suite.build_auth(
            scope.clone(),
            2,
            DeployAction::Stop {},
            now,
        ))))
        .await
        .expect("stop");
    assert!(matches!(
        stop_rec.resulting_state,
        ModuleRuntimeState::Stopped {
            last_artifact_sha256: Some(_),
            last_manifest_sha256: Some(_),
            ..
        }
    ));

    // Start 严禁携带新 wasm_bytes。
    let bad_start = DeployRequest::start(suite.sign_auth(suite.build_auth(
        scope.clone(),
        3,
        TestTrustSuite::start_action(&m1),
        now,
    )))
    .with_artifact(suite.sign_manifest(m1.clone()), wasm);
    assert!(matches!(
        agent.apply_deploy(bad_start).await,
        Err(DeployError::InvalidEnvelope(_))
    ));

    // seq=3: 合法 Start（无载荷）-> 恢复服务。
    let start_rec = agent
        .apply_deploy(DeployRequest::start(suite.sign_auth(suite.build_auth(
            scope.clone(),
            3,
            TestTrustSuite::start_action(&m1),
            now,
        ))))
        .await
        .expect("start from persisted stopped version");
    assert_eq!(start_rec.outcome, DeployOutcome::Succeeded);
    assert_eq!(
        agent
            .invoke_module(&scope, WasmInvokeInput::new("GET", "/api"))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"stoppable-v1"
    );

    // Rollback 禁止指向不在本 scope 历史中的未激活制品。
    let unknown_wasm = static_status_component(200, "never-activated");
    let m_unknown = suite.build_manifest(DEFAULT_MODULE_ID, "9.0.0", &unknown_wasm, now);
    let bad_rb = DeployRequest::rollback(suite.sign_auth(suite.build_auth(
        scope.clone(),
        4,
        TestTrustSuite::rollback_action(&m_unknown),
        now,
    )));
    assert!(matches!(
        agent.apply_deploy(bad_rb).await,
        Err(DeployError::ArtifactNotFound(_))
    ));

    // 探活死循环版本同样触发超时并落盘 RolledBack。
    let wasm_loop = infinite_loop_component();
    let m_loop = suite.build_manifest(DEFAULT_MODULE_ID, "9.9.9", &wasm_loop, now);
    let loop_req = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(
            scope.clone(),
            4,
            TestTrustSuite::activate_action(&m_loop),
            now,
        )),
        suite.sign_manifest(m_loop),
        wasm_loop,
    );
    assert!(matches!(
        agent.apply_deploy(loop_req).await,
        Err(DeployError::ProbeFailed(_))
    ));
}
