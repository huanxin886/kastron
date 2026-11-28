//! D4（韧性与收口专项）：
//! 1. 探活期间外部取消 + 直接 `drop(deploy_fut)`（含临界区前后），验证零账实分裂与孤儿 `in_progress` 自愈；
//! 2. 隔离写盘故障严格传播，恢复磁盘可写后正常闭环；
//! 3. 同一 scope 连续升级突破 `max_retained_artifacts`（`max = 2`, 升 4 代）滚动淘汰旧制品与孤儿 `.manifest.json`。

#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kastron_deploy::{
    DeployAction, DeployAgent, DeployAgentConfig, DeployError, DeployOutcome, DeployRequest,
    ModuleRuntimeState,
};
use kastron_plugin_wasm::{
    CancellationToken, HostHttpRequest, HostHttpResponse, HostIoError, HostIoFuture,
    HostIoProvider, NoopHostIoProvider, WasmInvokeInput,
};
use tokio::sync::Notify;

use common::{
    DEFAULT_MODULE_ID, TestTrustSuite, host_kv_get_component, now_unix_secs, spawn_test_agent,
    spawn_test_agent_with_host_io, static_status_component,
};

struct PausingProbeProvider {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    pause_key: String,
}

impl HostIoProvider for PausingProbeProvider {
    fn kv_get<'a>(
        &'a self,
        key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let should_pause = key == self.pause_key;
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        Box::pin(async move {
            if should_pause {
                entered.notify_waiters();
                release.notified().await;
            }
            Ok(Some(Bytes::from_static(b"ok")))
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async { Err(HostIoError::UpstreamFailed("unused".to_string())) })
    }
}

struct FailAfterPauseProvider {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    fail_on_resume: bool,
}

impl HostIoProvider for FailAfterPauseProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        let fail = self.fail_on_resume;
        Box::pin(async move {
            entered.notify_waiters();
            release.notified().await;
            if fail {
                Err(HostIoError::UpstreamFailed(
                    "injected probe failure".to_string(),
                ))
            } else {
                Ok(Some(Bytes::from_static(b"ok")))
            }
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async { Err(HostIoError::UpstreamFailed("unused".to_string())) })
    }
}

#[tokio::test]
async fn r1_cancel_and_direct_future_drop_before_and_during_commit_no_split_brain() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let now = now_unix_secs();
    let scope = suite.default_scope();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let provider = Arc::new(PausingProbeProvider {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        pause_key: "tenant/a/pause-probe".to_string(),
    });
    let (_dir, agent) = spawn_test_agent_with_host_io(
        &suite,
        ceiling,
        provider,
        DeployAgentConfig::default().with_probe_timeout(Duration::from_secs(5)),
    )
    .await;
    let agent = Arc::new(agent);

    // 0. 激活 v1 (seq=1) 建立在线基线。
    let wasm_v1 = static_status_component(200, "resilient-v1");
    let m1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm_v1, now);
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

    // A. 探活期间触发外部 `CancellationSignal` -> 取消并落盘 `RolledBack`，旧代 v1 零中断。
    let wasm_pause = host_kv_get_component("tenant/a/pause-probe", 1, false);
    let mut m_pause = suite.build_manifest(DEFAULT_MODULE_ID, "2.0.0-cancel", &wasm_pause, now);
    m_pause.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    let req_cancel = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(
            scope.clone(),
            2,
            TestTrustSuite::activate_action(&m_pause),
            now,
        )),
        suite.sign_manifest(m_pause.clone()),
        wasm_pause.clone(),
    );
    let cancel_token = CancellationToken::new();
    let a1 = Arc::clone(&agent);
    let sig = cancel_token.signal();
    let cancel_task =
        tokio::spawn(async move { a1.apply_deploy_cancellable(req_cancel, Some(sig)).await });
    entered.notified().await;
    cancel_token.cancel();
    let cancel_err = cancel_task
        .await
        .expect("join cancel task")
        .expect_err("cancelled probe must fail");
    assert!(matches!(
        cancel_err,
        DeployError::ProbeFailed(_) | DeployError::Runtime(_)
    ));
    let st_after_cancel = agent.journal().load_scope(&scope).unwrap();
    assert!(st_after_cancel.in_progress.is_none());
    assert_eq!(st_after_cancel.last_committed_seq, 2);
    assert_eq!(
        agent
            .invoke_module(&scope, WasmInvokeInput::new("GET", "/"))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"resilient-v1"
    );

    // B. 探活期间直接 `drop(deploy_fut)`（模拟 M4 50ms 强制丢弃外层 Future）->
    //    磁盘短暂遗留 `in_progress`，旧代 v1 仍在线；随后发 seq=4 自动自愈归档 seq=3 并正常发布！
    let req_drop = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(
            scope.clone(),
            3,
            TestTrustSuite::activate_action(&m_pause),
            now,
        )),
        suite.sign_manifest(m_pause),
        wasm_pause,
    );
    {
        let mut fut = Box::pin(agent.apply_deploy(req_drop.clone()));
        tokio::select! {
            biased;
            _ = &mut fut => panic!("paused probe should not finish before notify"),
            () = entered.notified() => {
                // 直接退出作用域 drop(fut)！
            }
        }
    }
    // 确认旧代 v1 零中断，随后直接推进 seq=4 发布 v2，验证孤儿 `in_progress(seq=3)` 自动自愈！
    assert_eq!(
        agent
            .invoke_module(&scope, WasmInvokeInput::new("GET", "/"))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"resilient-v1"
    );

    let wasm_v2 = static_status_component(200, "resilient-v2");
    let m2 = suite.build_manifest(DEFAULT_MODULE_ID, "2.0.0", &wasm_v2, now);
    let r4 = agent
        .apply_deploy(DeployRequest::activate(
            suite.sign_auth(suite.build_auth(
                scope.clone(),
                4,
                TestTrustSuite::activate_action(&m2),
                now,
            )),
            suite.sign_manifest(m2),
            wasm_v2,
        ))
        .await
        .expect("seq=4 must reconcile orphan seq=3 and succeed");
    assert_eq!(r4.outcome, DeployOutcome::Succeeded);
    assert_eq!(
        agent
            .invoke_module(&scope, WasmInvokeInput::new("GET", "/"))
            .await
            .unwrap()
            .body
            .as_ref(),
        b"resilient-v2"
    );
    // 已自愈归档的 seq=3：同授权重试幂等返回 RolledBack，同序号异授权仍精确硬拒 SequenceEquivocation！
    let retry_seq3 = agent
        .apply_deploy(req_drop)
        .await
        .expect("reconciled seq=3 retry returns RolledBack");
    assert!(matches!(
        retry_seq3.outcome,
        DeployOutcome::RolledBack { .. }
    ));
    assert!(matches!(
        agent
            .apply_deploy(DeployRequest::stop(suite.sign_auth(suite.build_auth(
                scope.clone(),
                3,
                DeployAction::Stop {},
                now,
            ))))
            .await,
        Err(DeployError::SequenceEquivocation { deploy_seq: 3, .. })
    ));

    // C. 临界区外层 Future 被立即 drop（模拟 M4 50ms 超时截断）：
    //    无论取消落在提交前还是提交临界区内，磁盘与内存槽位必须 100% 一致（绝无账实分裂）！
    let wasm_v3 = static_status_component(200, "resilient-v3");
    let m3 = suite.build_manifest(DEFAULT_MODULE_ID, "3.0.0", &wasm_v3, now);
    let req_v3 = DeployRequest::activate(
        suite.sign_auth(suite.build_auth(
            scope.clone(),
            5,
            TestTrustSuite::activate_action(&m3),
            now,
        )),
        suite.sign_manifest(m3),
        wasm_v3,
    );
    let _ = tokio::time::timeout(Duration::from_millis(5), agent.apply_deploy(req_v3)).await;
    // 给后台不可取消提交任务（若已进入临界区）充分时间完成并释放 OwnedMutexGuard。
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 紧接发 seq=6 Stop {} 保证与可能存在的后台临界区串行汇合，随后验证磁盘与内存状态 100% 一致。
    let disk_before_stop = agent.journal().load_scope(&scope).unwrap();
    if disk_before_stop.in_progress.is_none() {
        let mem_sha = agent
            .active_slot_info(&scope)
            .map(|i| i.artifact_sha256)
            .expect("active slot present");
        match &disk_before_stop.module_state {
            ModuleRuntimeState::Running {
                artifact_sha256, ..
            } => assert_eq!(
                &mem_sha, artifact_sha256,
                "memory active_slot and disk module_state must never split-brain"
            ),
            other => panic!("unexpected disk state: {other:?}"),
        }
    }

    // Stop 也走同样不可取消临界区：外层 1ms 超时丢弃后，若磁盘已落盘 Stopped 则内存必须也已移除槽位。
    let stop_req = DeployRequest::stop(suite.sign_auth(suite.build_auth(
        scope.clone(),
        6,
        DeployAction::Stop {},
        now,
    )));
    let _ = tokio::time::timeout(Duration::from_millis(1), agent.apply_deploy(stop_req)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let final_disk = agent.journal().load_scope(&scope).unwrap();
    if matches!(final_disk.module_state, ModuleRuntimeState::Stopped { .. }) {
        assert!(
            !agent.is_scope_active(&scope),
            "if Stop persisted to disk, memory slot must also be removed"
        );
    }
}

#[tokio::test]
async fn r2_quarantine_write_failure_propagates_and_recovers_when_writable() {
    let suite = TestTrustSuite::new();
    let ceiling = suite.default_ceiling();
    let dir = tempfile::tempdir().expect("tempdir");
    let now = now_unix_secs();
    let scope = suite.default_scope();

    // 1. 首次激活会调用 `tenant/a/recovery-gate` 探活的组件。
    let wasm_v1 = host_kv_get_component("tenant/a/recovery-gate", 1, false);
    let mut m1 = suite.build_manifest(DEFAULT_MODULE_ID, "1.0.0", &wasm_v1, now);
    m1.requested_capabilities.allowed_kv_prefixes = vec!["tenant/a".to_string()];
    {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        release.notify_one();
        let ok_provider = Arc::new(PausingProbeProvider {
            entered,
            release,
            pause_key: "never".to_string(),
        });
        let (agent, _) = DeployAgent::open_and_recover(
            dir.path(),
            suite.trust_root(),
            ceiling.clone(),
            ok_provider,
            DeployAgentConfig::default(),
        )
        .await
        .expect("open");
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
    }

    // 2. 重启恢复进入探活并暂停；期间将 `scopes/<key>.json` 替换为非空目录制造跨平台 100% 确定性写盘故障，
    //    随后令探活失败触发 `mark_quarantined` -> 必须严格向上传播 `DeployError::Io` 绝不静默吞错！
    let scope_file = dir
        .path()
        .join("scopes")
        .join(format!("{}.json", scope.storage_key()));
    let backup_bytes = fs::read(&scope_file).expect("read persisted scope journal");

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let fault_provider = Arc::new(FailAfterPauseProvider {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        fail_on_resume: true,
    });
    let dir_path = dir.path().to_path_buf();
    let trust_for_fault = suite.trust_root();
    let ceiling_for_fault = ceiling.clone();
    let recover_task = tokio::spawn(async move {
        DeployAgent::open_and_recover(
            dir_path,
            trust_for_fault,
            ceiling_for_fault,
            fault_provider,
            DeployAgentConfig::default(),
        )
        .await
    });

    entered.notified().await;
    fs::remove_file(&scope_file).expect("remove scope file to inject fault");
    fs::create_dir_all(scope_file.join("blocker")).expect("create blocking dir at scope path");
    release.notify_waiters();

    let fault_res = recover_task.await.expect("join fault recovery task");
    // 清理注入的故障目录并还原原持久化日志文件。
    fs::remove_dir_all(&scope_file).expect("cleanup fault dir");
    fs::write(&scope_file, &backup_bytes).expect("restore persisted scope journal");

    let err = match fault_res {
        Ok(_) => panic!("quarantine write failure must propagate and never be swallowed"),
        Err(err) => err,
    };
    assert!(
        matches!(err, DeployError::Io { .. }),
        "quarantine write error must propagate as DeployError::Io, got {err:?}"
    );

    // 3. 磁盘恢复可写后以离线吊销信任根再次 `open_and_recover` -> 隔离态成功落盘并彻底收敛！
    let mut revoked_trust = suite.trust_root();
    revoked_trust.revoke_key(suite.pub_key_id(0));
    let (agent, summary) = DeployAgent::open_and_recover(
        dir.path(),
        revoked_trust,
        ceiling,
        Arc::new(NoopHostIoProvider),
        DeployAgentConfig::default(),
    )
    .await
    .expect("recovery succeeds once disk is writable");
    assert_eq!(summary.quarantined_scopes.len(), 1);
    assert!(matches!(
        agent.journal().load_scope(&scope).unwrap().module_state,
        ModuleRuntimeState::Quarantined { .. }
    ));
}

#[tokio::test]
async fn r3_rolling_upgrades_past_max_retained_artifacts_prune_old_and_orphan_manifests() {
    let suite = TestTrustSuite::new();
    let mut ceiling = suite.default_ceiling();
    ceiling.max_retained_artifacts = 2;
    let (_dir, agent) = spawn_test_agent(&suite, ceiling, DeployAgentConfig::default()).await;
    let now = now_unix_secs();
    let scope = suite.default_scope();

    let mut manifests = Vec::new();
    for seq in 1u64..=4 {
        let body = format!("rolling-v{seq}");
        let wasm = static_status_component(200, &body);
        let m = suite.build_manifest(DEFAULT_MODULE_ID, &format!("{seq}.0.0"), &wasm, now);
        let man_sha = m.manifest_digest_hex().unwrap();
        let art_sha = m.artifact_sha256.clone();

        let receipt = agent
            .apply_deploy(DeployRequest::activate(
                suite.sign_auth(suite.build_auth(
                    scope.clone(),
                    seq,
                    TestTrustSuite::activate_action(&m),
                    now,
                )),
                suite.sign_manifest(m),
                wasm,
            ))
            .await
            .unwrap_or_else(|e| {
                panic!("rolling upgrade seq={seq} must NOT fail with StagingQuotaExceeded: {e:?}")
            });
        assert_eq!(receipt.outcome, DeployOutcome::Succeeded);

        let out = agent
            .invoke_module(&scope, WasmInvokeInput::new("GET", "/version"))
            .await
            .expect("invoke active version");
        assert_eq!(out.body.as_ref(), body.as_bytes());
        manifests.push((art_sha, man_sha));
    }

    // 保留制品数严格受 `max_retained_artifacts = 2` 约束，最老的 v1/v2 制品及孤儿 `.manifest.json` 已被清理！
    let retained = agent.staging().list_retained_artifacts().unwrap();
    assert!(
        retained.len() <= 2,
        "retained artifacts ({}) must stay <= max_retained_artifacts (2)",
        retained.len()
    );
    let (v1_art, v1_man) = &manifests[0];
    let (v2_art, v2_man) = &manifests[1];
    let (v4_art, v4_man) = &manifests[3];

    assert!(!agent.staging().has_artifact_pair(v1_art, v1_man));
    assert!(!agent.staging().has_manifest(v1_man));
    assert!(!agent.staging().has_artifact_pair(v2_art, v2_man));
    assert!(!agent.staging().has_manifest(v2_man));
    assert!(agent.staging().has_artifact_pair(v4_art, v4_man));
}
