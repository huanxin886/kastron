use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::audit::{AuditEventDraft, AuditOperation, AuditOutcome, AuditSequencer};
use crate::auth::RevocationLedger;
use crate::core::error::{KastronError, run_in_sanitized_panic_scope};
use crate::core::router::{KastronConfig, SharedRuntimeResources};
use crate::core::types::RuntimeTelemetry;
use crate::http::edge::admission::AdmissionController;
use crate::module::lifecycle::SanitizedModuleFuture;
use crate::module::{InitializedModules, ModuleError, resolve_module_order};
use crate::reload::publisher::PublishHandle;
use crate::reload::publisher::drain::{
    DrainChannelGuard, drain_abandoned_snapshot, drain_retired_snapshot,
};
use crate::reload::snapshot::{RuntimeSnapshot, SnapshotCandidate, SnapshotVersion};
use crate::reload::{DrainReport, ReloadConfig, ReloadError};

/// 连接级基线配置：在 `bootstrap` 时锁定，热发布候选若尝试变更这些无法在旧 keep-alive 连接上原子生效的参数将被明确拒绝。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ConnectionConfigBaseline {
    pub(super) max_connections: usize,
    pub(super) header_read_timeout: Duration,
    pub(super) stream_idle_timeout: Duration,
}

impl ConnectionConfigBaseline {
    pub(super) fn from_config(cfg: &KastronConfig) -> Self {
        Self {
            max_connections: cfg.max_connections,
            header_read_timeout: cfg.header_read_timeout,
            stream_idle_timeout: cfg.stream_idle_timeout,
        }
    }

    pub(super) fn validate_candidate(&self, cfg: &KastronConfig) -> Result<(), ReloadError> {
        if cfg.max_connections != self.max_connections {
            return Err(ReloadError::UnsupportedConfigChange {
                field: "max_connections",
                baseline: self.max_connections.to_string(),
                candidate: cfg.max_connections.to_string(),
            });
        }
        if cfg.header_read_timeout != self.header_read_timeout {
            return Err(ReloadError::UnsupportedConfigChange {
                field: "header_read_timeout",
                baseline: format!("{:?}", self.header_read_timeout),
                candidate: format!("{:?}", cfg.header_read_timeout),
            });
        }
        if cfg.stream_idle_timeout != self.stream_idle_timeout {
            return Err(ReloadError::UnsupportedConfigChange {
                field: "stream_idle_timeout",
                baseline: format!("{:?}", self.stream_idle_timeout),
                candidate: format!("{:?}", cfg.stream_idle_timeout),
            });
        }
        Ok(())
    }
}

pub(super) struct CommitRequest {
    pub(super) candidate: Box<SnapshotCandidate>,
    pub(super) operation: AuditOperation,
    pub(super) reply: oneshot::Sender<Result<PublishHandle, ReloadError>>,
}

pub(super) enum PublisherCommand {
    Commit(CommitRequest),
    Shutdown,
}

pub(super) struct PublisherActorState {
    pub(super) current: Arc<ArcSwap<RuntimeSnapshot>>,
    pub(super) audit: Arc<AuditSequencer>,
    pub(super) config: ReloadConfig,
    pub(super) baseline_conn_config: ConnectionConfigBaseline,
    pub(super) admission: Arc<AdmissionController>,
    pub(super) conn_semaphore: Arc<Semaphore>,
    pub(super) server_telemetry: Arc<RuntimeTelemetry>,
    pub(super) revocation_ledger: RevocationLedger,
    pub(super) shutting_down: Arc<AtomicBool>,
    pub(super) shutdown_tx: watch::Sender<Option<DrainReport>>,
    pub(super) pending_drains: Vec<JoinHandle<DrainReport>>,
}

struct PreparedCommit {
    next_version: SnapshotVersion,
    previous_version: SnapshotVersion,
    old_snapshot: Arc<RuntimeSnapshot>,
    new_snapshot: Arc<RuntimeSnapshot>,
    audit_seq: u64,
}

struct InFlightCommit {
    cancel_tx: watch::Sender<bool>,
    result_rx: oneshot::Receiver<Result<PreparedCommit, ReloadError>>,
    reply: oneshot::Sender<Result<PublishHandle, ReloadError>>,
}

/// 独立串行事务驱动协程：独占发布、回切与停机状态机。
///
/// - 耗时的候选初始化/探活/审计运行在可中断的后台子任务中，主循环通过 `tokio::select!` 并发监听 `Shutdown` 命令；
/// - 收到 `Shutdown` 时立即向在途发布发送取消信号（触发逆序回滚与探活租约排空）并立即排空停机线上快照，
///   彻底杜绝卡死的发布事务阻断服务停机。
pub(super) async fn run_publisher_actor(
    mut state: PublisherActorState,
    mut cmd_rx: mpsc::UnboundedReceiver<PublisherCommand>,
) {
    let mut queued_commits: VecDeque<CommitRequest> = VecDeque::new();
    let mut in_flight: Option<InFlightCommit> = None;

    loop {
        if in_flight.is_none() && !state.shutting_down.load(Ordering::Acquire) {
            if let Some(req) = queued_commits.pop_front() {
                in_flight = start_commit_if_valid(&state, req);
            }
        }

        if let Some(active_commit) = in_flight.as_mut() {
            tokio::select! {
                biased;
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(PublisherCommand::Commit(req)) => {
                            if state.shutting_down.load(Ordering::Acquire) {
                                let _ = req.reply.send(Err(ReloadError::PublisherShuttingDown));
                            } else {
                                queued_commits.push_back(req);
                            }
                        }
                        Some(PublisherCommand::Shutdown) => {
                            // 立即中断在途发布并拒绝全部排队提交，随后立刻执行线上快照排空停机。
                            let finished = in_flight.take().expect("active in-flight commit");
                            let _ = finished.cancel_tx.send(true);
                            let _ = finished.reply.send(Err(ReloadError::PublisherShuttingDown));
                            reject_queued_commits(&mut queued_commits);
                            execute_publisher_shutdown(&mut state).await;
                        }
                        None => {
                            // 所有外部 publisher 句柄已释放：先取消尚未审计的候选并拒绝排队提交；
                            // 若子任务已写入 Committed 审计，必须完成 finalize_prepared_commit 切换与旧版排空，绝不裸丢。
                            let finished = in_flight.take().expect("active in-flight commit");
                            let _ = finished.cancel_tx.send(true);
                            reject_queued_commits(&mut queued_commits);
                            if let Ok(Ok(prepared)) = finished.result_rx.await {
                                let outcome = finalize_prepared_commit(&mut state, prepared).await;
                                let _ = finished.reply.send(outcome);
                            }
                            break;
                        }
                    }
                }
                res = &mut active_commit.result_rx => {
                    let finished = in_flight.take().expect("active in-flight commit");
                    let outcome = match res {
                        Ok(Ok(prepared)) => finalize_prepared_commit(&mut state, prepared).await,
                        Ok(Err(err)) => Err(err),
                        Err(_) => Err(ReloadError::PublisherShuttingDown),
                    };
                    let _ = finished.reply.send(outcome);
                }
            }
        } else {
            let Some(cmd) = cmd_rx.recv().await else {
                break;
            };
            match cmd {
                PublisherCommand::Commit(req) => {
                    if state.shutting_down.load(Ordering::Acquire) {
                        let _ = req.reply.send(Err(ReloadError::PublisherShuttingDown));
                    } else {
                        in_flight = start_commit_if_valid(&state, req);
                    }
                }
                PublisherCommand::Shutdown => {
                    reject_queued_commits(&mut queued_commits);
                    execute_publisher_shutdown(&mut state).await;
                }
            }
        }
    }
}

fn reject_queued_commits(queued: &mut VecDeque<CommitRequest>) {
    while let Some(req) = queued.pop_front() {
        let _ = req.reply.send(Err(ReloadError::PublisherShuttingDown));
    }
}

async fn execute_publisher_shutdown(state: &mut PublisherActorState) {
    if state.shutdown_tx.borrow().is_some() {
        return;
    }
    state.shutting_down.store(true, Ordering::Release);

    // 先排空此前所有已发起但尚未收敛的退役快照排空任务。
    let pending = std::mem::take(&mut state.pending_drains);
    for handle in pending {
        let _ = handle.await;
    }

    let active = state.current.load_full();
    let report =
        drain_retired_snapshot(active, state.config.clone(), Arc::clone(&state.audit)).await;
    let _ = state.shutdown_tx.send(Some(report));
}

fn start_commit_if_valid(
    state: &PublisherActorState,
    req: CommitRequest,
) -> Option<InFlightCommit> {
    let CommitRequest {
        candidate,
        operation,
        reply,
    } = req;
    if state.shutting_down.load(Ordering::Acquire) {
        let _ = reply.send(Err(ReloadError::PublisherShuttingDown));
        return None;
    }

    let old_snapshot = state.current.load_full();
    let previous_version = old_snapshot.version();
    let next_version = match previous_version.checked_next() {
        Some(v) => v,
        None => {
            let _ = reply.send(Err(ReloadError::VersionExhausted {
                current: previous_version,
            }));
            return None;
        }
    };

    // 在任何模块副作用发生前校验连接级基线配置一致性。
    if let Err(err) = state
        .baseline_conn_config
        .validate_candidate(candidate.builder.config())
    {
        let _ = reply.send(Err(err));
        return None;
    }

    let shared_resources = SharedRuntimeResources {
        admission: Arc::clone(&state.admission),
        conn_semaphore: Arc::clone(&state.conn_semaphore),
        telemetry: Arc::clone(&state.server_telemetry),
        revocation_ledger: state.revocation_ledger.clone(),
    };
    let config = state.config.clone();
    let audit = Arc::clone(&state.audit);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (result_tx, result_rx) = oneshot::channel();

    tokio::spawn(async move {
        let audit_for_abort = Arc::clone(&audit);
        let outcome = run_candidate_prepare_and_audit(
            next_version,
            previous_version,
            old_snapshot,
            *candidate,
            operation,
            shared_resources,
            config.clone(),
            audit,
            cancel_rx,
        )
        .await;

        match outcome {
            Ok(prepared) => {
                // 若主循环已进入停机并关闭 result_rx，安全排空候选快照并补记中止审计消除账本歧义。
                if let Err(Ok(abandoned)) = result_tx.send(Ok(prepared)) {
                    abandon_audited_prepared_commit(abandoned, &config, &audit_for_abort).await;
                }
            }
            Err(err) => {
                let _ = result_tx.send(Err(err));
            }
        }
    });

    Some(InFlightCommit {
        cancel_tx,
        result_rx,
        reply,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_candidate_prepare_and_audit(
    next_version: SnapshotVersion,
    previous_version: SnapshotVersion,
    old_snapshot: Arc<RuntimeSnapshot>,
    candidate: SnapshotCandidate,
    operation: AuditOperation,
    shared_resources: SharedRuntimeResources,
    config: ReloadConfig,
    audit: Arc<AuditSequencer>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<PreparedCommit, ReloadError> {
    let reason = candidate.reason.clone();
    let new_snapshot = prepare_candidate_snapshot(
        next_version,
        candidate,
        shared_resources,
        &config,
        Some(cancel_rx.clone()),
    )
    .await?;

    if *cancel_rx.borrow() {
        drain_abandoned_snapshot(new_snapshot, &config).await;
        return Err(ReloadError::PublisherShuttingDown);
    }

    let mut draft = AuditEventDraft::new(
        operation,
        format!("snapshot:{next_version}"),
        AuditOutcome::Committed,
    )
    .with_target_version(next_version.as_u64());
    if let Some(r) = reason {
        draft = draft.with_reason(r);
    }

    let audit_res = tokio::select! {
        biased;
        _ = wait_cancel_true(&mut cancel_rx) => None,
        res = audit.append_next(draft) => Some(res),
    };

    let audit_seq = match audit_res {
        Some(Ok(seq)) => seq,
        Some(Err(audit_err)) => {
            drain_abandoned_snapshot(new_snapshot, &config).await;
            return Err(ReloadError::AuditFailed {
                version: next_version,
                source: audit_err,
            });
        }
        None => {
            drain_abandoned_snapshot(new_snapshot, &config).await;
            return Err(ReloadError::PublisherShuttingDown);
        }
    };

    Ok(PreparedCommit {
        next_version,
        previous_version,
        old_snapshot,
        new_snapshot,
        audit_seq,
    })
}

async fn abandon_audited_prepared_commit(
    prepared: PreparedCommit,
    config: &ReloadConfig,
    audit: &Arc<AuditSequencer>,
) {
    let version = prepared.next_version;
    drain_abandoned_snapshot(prepared.new_snapshot, config).await;
    // 候选已写入 Committed 审计但因并发停机未切流上线，补记中止/退役审计消除账本尾歧义。
    let draft = AuditEventDraft::new(
        AuditOperation::ModuleShutdown,
        format!("snapshot:{version}"),
        AuditOutcome::Failed,
    )
    .with_target_version(version.as_u64())
    .with_reason(format!(
        "candidate snapshot {version} (audit_seq={}) aborted by concurrent shutdown before activation",
        prepared.audit_seq
    ));
    audit.enqueue_pending(draft);
    let _ = tokio::time::timeout(
        config.module_shutdown_timeout.min(Duration::from_secs(2)),
        audit.flush_pending(),
    )
    .await;
}

async fn finalize_prepared_commit(
    state: &mut PublisherActorState,
    prepared: PreparedCommit,
) -> Result<PublishHandle, ReloadError> {
    if state.shutting_down.load(Ordering::Acquire) {
        abandon_audited_prepared_commit(prepared, &state.config, &state.audit).await;
        return Err(ReloadError::PublisherShuttingDown);
    }

    let PreparedCommit {
        next_version,
        previous_version,
        old_snapshot,
        new_snapshot,
        audit_seq,
    } = prepared;

    // 原子切换至新不可变快照，并立即标记旧快照进入排空阶段。
    state.current.store(Arc::clone(&new_snapshot));
    old_snapshot.leases().mark_draining();

    let (drain_tx, drain_rx) = watch::channel(None);
    let drain_cfg = state.config.clone();
    let drain_audit = Arc::clone(&state.audit);
    let drain_task = tokio::spawn(async move {
        let channel_guard = DrainChannelGuard::new(
            Arc::clone(&old_snapshot),
            Arc::clone(&drain_audit),
            drain_tx,
        );
        let report = drain_retired_snapshot(old_snapshot, drain_cfg, drain_audit).await;
        channel_guard.finish(report.clone());
        report
    });

    state.pending_drains.retain(|h| !h.is_finished());
    state.pending_drains.push(drain_task);

    Ok(PublishHandle {
        version: next_version,
        previous_version,
        audit_seq,
        drain_rx,
    })
}

async fn wait_cancel_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

pub(super) async fn prepare_candidate_snapshot(
    version: SnapshotVersion,
    candidate: SnapshotCandidate,
    shared: SharedRuntimeResources,
    config: &ReloadConfig,
    mut cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<Arc<RuntimeSnapshot>, ReloadError> {
    let SnapshotCandidate {
        mut builder,
        modules,
        base_services,
        probe,
        reason: _,
    } = candidate;

    // 1. 静态拓扑排序校验（内置脱敏 panic 边界，防 `name`/`provides`/`requires` 击穿 actor）。
    let pre_keys = base_services.keys();
    let ordered_modules =
        match run_in_sanitized_panic_scope(|| resolve_module_order(modules, &pre_keys)) {
            Ok(res) => res?,
            Err(()) => {
                return Err(ReloadError::Module(ModuleError::MetadataPanicked {
                    index: 0,
                    hook: "resolve_module_order",
                }));
            }
        };

    // 2. 按拓扑序装配路由（包入脱敏 panic 边界）并执行两阶段无 panic 路由/鉴权预检。
    for (idx, module) in ordered_modules.iter().enumerate() {
        let mod_name = run_in_sanitized_panic_scope(|| module.name().to_owned()).map_err(|()| {
            ReloadError::Module(ModuleError::MetadataPanicked {
                index: idx,
                hook: "name",
            })
        })?;
        builder = match run_in_sanitized_panic_scope(|| module.register_routes(builder)) {
            Ok(next_builder) => next_builder,
            Err(()) => {
                return Err(ReloadError::RouteRegistrationPanicked { module: mod_name });
            }
        };
    }
    let app = builder.build_with_shared_runtime((), shared)?;

    // 3. 按拓扑序异步初始化模块（支持被 Shutdown 取消中断并自动逆序回滚）。
    let initialized = InitializedModules::initialize_with_cancel(
        version.as_u64(),
        ordered_modules,
        base_services,
        config.module_shutdown_timeout,
        cancel_rx.clone(),
    )
    .await?;

    let snapshot = Arc::new(RuntimeSnapshot::new(version, app, initialized));

    // 4. 若配置了探活回调，将调用、轮询、析构与取消全部纳入脱敏边界；失败或取消先排空探活租约再停机模块。
    if let Some(probe_fn) = probe {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            drain_abandoned_snapshot(snapshot, config).await;
            return Err(ReloadError::PublisherShuttingDown);
        }

        enum ProbeOutcome {
            Ok,
            Failed(KastronError),
            Cancelled,
        }

        let probe_outcome = match run_in_sanitized_panic_scope(|| probe_fn(&snapshot)) {
            Ok(fut) => {
                let sanitized = SanitizedModuleFuture::new(fut);
                match cancel_rx.as_mut() {
                    Some(rx) => {
                        tokio::select! {
                            biased;
                            _ = wait_cancel_true(rx) => ProbeOutcome::Cancelled,
                            res = sanitized => match res {
                                Ok(Ok(())) => ProbeOutcome::Ok,
                                Ok(Err(err)) => ProbeOutcome::Failed(err),
                                Err(()) => ProbeOutcome::Failed(KastronError::internal(
                                    "candidate probe panicked (sanitized)",
                                )),
                            }
                        }
                    }
                    None => match sanitized.await {
                        Ok(Ok(())) => ProbeOutcome::Ok,
                        Ok(Err(err)) => ProbeOutcome::Failed(err),
                        Err(()) => ProbeOutcome::Failed(KastronError::internal(
                            "candidate probe panicked (sanitized)",
                        )),
                    },
                }
            }
            Err(()) => ProbeOutcome::Failed(KastronError::internal(
                "candidate probe panicked before polling (sanitized)",
            )),
        };

        match probe_outcome {
            ProbeOutcome::Ok => {}
            ProbeOutcome::Cancelled => {
                drain_abandoned_snapshot(snapshot, config).await;
                return Err(ReloadError::PublisherShuttingDown);
            }
            ProbeOutcome::Failed(err) => {
                drain_abandoned_snapshot(snapshot, config).await;
                return Err(ReloadError::ProbeFailed {
                    version,
                    source: err,
                });
            }
        }
    }

    Ok(snapshot)
}
