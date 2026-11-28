mod actor;
mod drain;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

use crate::audit::{
    AuditError, AuditEventDraft, AuditOperation, AuditOutcome, AuditSequencer, AuditSink,
    RevokeAuditError,
};
use crate::auth::RevocationLedger;
use crate::core::router::SharedRuntimeResources;
use crate::core::spec::validate_config;
use crate::core::types::{RequestOutcomeStats, RuntimeTelemetry};
use crate::http::edge::admission::AdmissionController;
use crate::module::ModuleShutdownReport;
use crate::reload::publisher::actor::{
    CommitRequest, ConnectionConfigBaseline, PublisherActorState, PublisherCommand,
    prepare_candidate_snapshot, run_publisher_actor,
};
use crate::reload::publisher::drain::drain_abandoned_snapshot;
use crate::reload::service::ReloadableKastronService;
use crate::reload::snapshot::{RuntimeSnapshot, SnapshotCandidate, SnapshotVersion};
use crate::reload::{DrainOutcome, DrainReport, ReloadConfig, ReloadError};

/// `bootstrap` 通道交接 RAII 守卫：
/// 若调用方在 `tx.send(Ok(handoff))` 成功入队后、`rx.await` 取走前取消（drop）了 future，
/// 通道内未被取走的 `SnapshotPublisher` 在析构时自动向后台 actor 发送 `Shutdown` 触发模块逆序清理。
struct BootstrapHandoff {
    publisher: Option<SnapshotPublisher>,
}

impl BootstrapHandoff {
    fn new(publisher: SnapshotPublisher) -> Self {
        Self {
            publisher: Some(publisher),
        }
    }

    fn take_publisher(mut self) -> SnapshotPublisher {
        self.publisher
            .take()
            .expect("bootstrap handoff consumed once")
    }
}

impl Drop for BootstrapHandoff {
    fn drop(&mut self) {
        if let Some(unclaimed) = self.publisher.take() {
            unclaimed.shutting_down.store(true, Ordering::Release);
            let _ = unclaimed.cmd_tx.send(PublisherCommand::Shutdown);
        }
    }
}

/// 一次成功切换后的发布句柄，可实时等待旧快照排空完成并获取 [`DrainReport`]。
#[derive(Clone)]
pub struct PublishHandle {
    pub version: SnapshotVersion,
    pub previous_version: SnapshotVersion,
    pub audit_seq: u64,
    pub(super) drain_rx: watch::Receiver<Option<DrainReport>>,
}

impl fmt::Debug for PublishHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishHandle")
            .field("version", &self.version)
            .field("previous_version", &self.previous_version)
            .field("audit_seq", &self.audit_seq)
            .field("drain_finished", &self.drain_rx.borrow().is_some())
            .finish()
    }
}

impl PublishHandle {
    pub fn try_drain_report(&self) -> Option<DrainReport> {
        self.drain_rx.borrow().clone()
    }

    /// 异步等待被替换的旧快照完成租约排空与逆拓扑序模块停机（绝不掩盖后台任务故障）。
    pub async fn wait_drain(&self) -> DrainReport {
        let mut rx = self.drain_rx.clone();
        loop {
            if let Some(report) = rx.borrow().clone() {
                return report;
            }
            if rx.changed().await.is_err() {
                return rx.borrow().clone().unwrap_or_else(|| DrainReport {
                    retired_version: self.previous_version,
                    outcome: DrainOutcome::TaskFailed {
                        remaining_leases: 0,
                        reason: "drain report channel closed before delivering terminal report"
                            .to_owned(),
                    },
                    module_shutdown: ModuleShutdownReport::default(),
                    module_shutdown_deferred: false,
                    audit_persisted: false,
                    pending_audit_events: 0,
                });
            }
        }
    }
}

/// 取消安全的串行快照热发布控制器。
///
/// - 所有写路径（发布、回切、停机）由独立后台事务协程驱动，停机命令可立即抢占卡住的在途发布；
/// - 跨版本共享全局 [`AdmissionController`]（请求并发硬上限）、连接许可信号量、累计统计与
///   [`RevocationLedger`]（版本外凭据吊销墓碑），并经由统一 [`AuditSequencer`] 写盘。
pub struct SnapshotPublisher {
    current: Arc<ArcSwap<RuntimeSnapshot>>,
    cmd_tx: mpsc::UnboundedSender<PublisherCommand>,
    audit: Arc<AuditSequencer>,
    config: ReloadConfig,
    admission: Arc<AdmissionController>,
    conn_semaphore: Arc<Semaphore>,
    server_telemetry: Arc<RuntimeTelemetry>,
    revocation_ledger: RevocationLedger,
    shutting_down: Arc<AtomicBool>,
    shutdown_rx: watch::Receiver<Option<DrainReport>>,
}

impl fmt::Debug for SnapshotPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotPublisher")
            .field("current_version", &self.current_version())
            .field("config", &self.config)
            .field("shutting_down", &self.shutting_down.load(Ordering::Acquire))
            .field("pending_audit_events", &self.audit.pending_count())
            .finish()
    }
}

impl SnapshotPublisher {
    /// 以首个候选快照引导启动发布器（初始版本号为 `v1`，审计序号从 `1` 起步）。
    pub async fn bootstrap(
        initial: SnapshotCandidate,
        audit_sink: Arc<dyn AuditSink>,
        config: ReloadConfig,
    ) -> Result<Self, ReloadError> {
        Self::bootstrap_with_last_audit_seq(initial, audit_sink, 0, config).await
    }

    /// 在从持久化审计日志恢复后，以指定历史最大审计序号引导启动发布器。
    pub async fn bootstrap_with_last_audit_seq(
        initial: SnapshotCandidate,
        audit_sink: Arc<dyn AuditSink>,
        initial_last_audit_seq: u64,
        config: ReloadConfig,
    ) -> Result<Self, ReloadError> {
        let sequencer = Arc::new(AuditSequencer::new(audit_sink, initial_last_audit_seq));
        Self::bootstrap_with_sequencer(initial, sequencer, config).await
    }

    /// 使用外部预构造的共享 [`AuditSequencer`] 引导启动发布器（保证全流程共用唯一序列器）。
    pub async fn bootstrap_with_sequencer(
        initial: SnapshotCandidate,
        audit: Arc<AuditSequencer>,
        config: ReloadConfig,
    ) -> Result<Self, ReloadError> {
        Self::bootstrap_internal(
            SnapshotVersion::new(1),
            initial,
            audit,
            RevocationLedger::new(),
            config,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn bootstrap_at_version(
        initial_version: SnapshotVersion,
        initial: SnapshotCandidate,
        audit_sink: Arc<dyn AuditSink>,
        config: ReloadConfig,
    ) -> Result<Self, ReloadError> {
        let sequencer = Arc::new(AuditSequencer::new(audit_sink, 0));
        Self::bootstrap_internal(
            initial_version,
            initial,
            sequencer,
            RevocationLedger::new(),
            config,
        )
        .await
    }

    async fn bootstrap_internal(
        version: SnapshotVersion,
        initial: SnapshotCandidate,
        audit: Arc<AuditSequencer>,
        revocation_ledger: RevocationLedger,
        config: ReloadConfig,
    ) -> Result<Self, ReloadError> {
        // 先校验基础配置（防止非法 max_connections/max_concurrency > Semaphore::MAX_PERMITS 在建信号量时 panic）。
        validate_config(initial.builder.config())?;

        // 将引导准备放进独立任务执行，并通过 BootstrapHandoff RAII 守卫覆盖通道交接取消窗口。
        let (tx, rx) = oneshot::channel::<Result<BootstrapHandoff, ReloadError>>();
        tokio::spawn(async move {
            let init_cfg = initial.builder.config().clone();
            let baseline_conn_config = ConnectionConfigBaseline::from_config(&init_cfg);
            let admission = Arc::new(AdmissionController::new(
                init_cfg.max_concurrency,
                init_cfg.max_wait_queue,
            ));
            let conn_semaphore = Arc::new(Semaphore::new(init_cfg.max_connections));
            let server_telemetry = Arc::new(RuntimeTelemetry::default());

            let shared = SharedRuntimeResources {
                admission: Arc::clone(&admission),
                conn_semaphore: Arc::clone(&conn_semaphore),
                telemetry: Arc::clone(&server_telemetry),
                revocation_ledger: revocation_ledger.clone(),
            };

            let reason = initial.reason.clone();
            let snapshot =
                match prepare_candidate_snapshot(version, initial, shared, &config, None).await {
                    Ok(snap) => snap,
                    Err(err) => {
                        let _ = tx.send(Err(err));
                        return;
                    }
                };

            if tx.is_closed() {
                drain_abandoned_snapshot(snapshot, &config).await;
                return;
            }

            let mut draft = AuditEventDraft::new(
                AuditOperation::Publish,
                format!("snapshot:{version}"),
                AuditOutcome::Committed,
            )
            .with_target_version(version.as_u64());
            if let Some(r) = reason {
                draft = draft.with_reason(r);
            }

            if let Err(audit_err) = audit.append_next(draft).await {
                drain_abandoned_snapshot(snapshot, &config).await;
                let _ = tx.send(Err(ReloadError::AuditFailed {
                    version,
                    source: audit_err,
                }));
                return;
            }

            let current = Arc::new(ArcSwap::from(snapshot));
            let shutting_down = Arc::new(AtomicBool::new(false));
            let (shutdown_tx, shutdown_rx) = watch::channel(None);
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

            let actor_state = PublisherActorState {
                current: Arc::clone(&current),
                audit: Arc::clone(&audit),
                config: config.clone(),
                baseline_conn_config,
                admission: Arc::clone(&admission),
                conn_semaphore: Arc::clone(&conn_semaphore),
                server_telemetry: Arc::clone(&server_telemetry),
                revocation_ledger: revocation_ledger.clone(),
                shutting_down: Arc::clone(&shutting_down),
                shutdown_tx,
                pending_drains: Vec::new(),
            };

            // 先拉起 actor 协程，再通过 BootstrapHandoff 投递回执：无论 tx.send 失败还是 rx 在取出前被 drop，
            // BootstrapHandoff::drop 都会立即发送 Shutdown 命令由 actor 安全排空并清理全部模块后退出。
            tokio::spawn(run_publisher_actor(actor_state, cmd_rx));

            let publisher = Self {
                current,
                cmd_tx,
                audit,
                config,
                admission,
                conn_semaphore,
                server_telemetry,
                revocation_ledger,
                shutting_down,
                shutdown_rx,
            };

            let _ = tx.send(Ok(BootstrapHandoff::new(publisher)));
        });

        match rx.await {
            Ok(Ok(handoff)) => Ok(handoff.take_publisher()),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(ReloadError::PublisherShuttingDown),
        }
    }

    /// 构造与本发布器共享同一 `ArcSwap<RuntimeSnapshot>`、全局并发控制与累计统计的外层稳定热发布服务。
    pub fn service(&self) -> ReloadableKastronService {
        ReloadableKastronService::new(
            Arc::clone(&self.current),
            Arc::clone(&self.admission),
            Arc::clone(&self.conn_semaphore),
            Arc::clone(&self.server_telemetry),
        )
    }

    pub fn current_snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.current.load_full()
    }

    pub fn current_version(&self) -> SnapshotVersion {
        self.current.load().version()
    }

    pub fn config(&self) -> &ReloadConfig {
        &self.config
    }

    /// 返回跨版本累计的共享服务端统计（含连接层错误与过载响应）。
    pub fn stats(&self) -> RequestOutcomeStats {
        self.server_telemetry.snapshot()
    }

    pub fn available_concurrency_permits(&self) -> usize {
        self.admission.available_global_permits()
    }

    /// 返回发布器下全部快照共享的版本外凭据吊销墓碑账本。
    pub fn revocation_ledger(&self) -> &RevocationLedger {
        &self.revocation_ledger
    }

    /// 返回发布器统一使用的 [`AuditSequencer`]（不再暴露裸 `AuditSink` 以防绕过序号器）。
    pub fn audit_sequencer(&self) -> &Arc<AuditSequencer> {
        &self.audit
    }

    pub fn current_audit_seq(&self) -> u64 {
        self.audit.current_seq()
    }

    pub async fn last_audit_seq(&self) -> u64 {
        self.audit.current_seq()
    }

    pub fn pending_audit_count(&self) -> usize {
        self.audit.pending_count()
    }

    pub async fn flush_pending_audits(&self) -> Result<Vec<(String, u64)>, AuditError> {
        self.audit.flush_pending().await
    }

    /// 取消安全地串行发布新候选快照。
    pub async fn publish(
        &self,
        candidate: SnapshotCandidate,
    ) -> Result<PublishHandle, ReloadError> {
        self.submit_commit(candidate, AuditOperation::Publish).await
    }

    /// 将回切目标规格作为一次版本号严格单调 `+1` 的新提交进行校验、审计、切换与排空。
    pub async fn rollback_to_spec(
        &self,
        candidate: SnapshotCandidate,
    ) -> Result<PublishHandle, ReloadError> {
        self.submit_commit(candidate, AuditOperation::Rollback)
            .await
    }

    async fn submit_commit(
        &self,
        candidate: SnapshotCandidate,
        operation: AuditOperation,
    ) -> Result<PublishHandle, ReloadError> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(ReloadError::PublisherShuttingDown);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(PublisherCommand::Commit(CommitRequest {
                candidate: Box::new(candidate),
                operation,
                reply: reply_tx,
            }))
            .map_err(|_| ReloadError::PublisherShuttingDown)?;
        reply_rx
            .await
            .map_err(|_| ReloadError::PublisherShuttingDown)?
    }

    /// 通过发布器共享的 [`AuditSequencer`] 执行一条安全优先的凭据吊销审计。
    pub async fn audited_revoke<F, Fut, E>(
        &self,
        subject: impl Into<String>,
        reason: Option<String>,
        revoke_op: F,
    ) -> Result<(bool, u64), RevokeAuditError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<bool, E>>,
    {
        self.audit.audited_revoke(subject, reason, revoke_op).await
    }

    /// 在版本外共享墓碑账本的 `subject` 命名空间中立即吊销指定主体凭据并同步入队持久化审计。
    pub async fn revoke_credential(
        &self,
        scheme: impl Into<String>,
        credential_id: impl Into<String>,
        reason: Option<String>,
    ) -> Result<(bool, u64), RevokeAuditError<std::convert::Infallible>> {
        let scheme = scheme.into();
        let credential_id = credential_id.into();
        let already = self
            .revocation_ledger
            .is_subject_revoked(&scheme, &credential_id);
        let _gen = self
            .revocation_ledger
            .revoke_subject(&scheme, &credential_id);

        let mut draft = AuditEventDraft::new(
            AuditOperation::Revoke,
            format!("{scheme}:{credential_id}"),
            AuditOutcome::Committed,
        );
        if let Some(r) = reason {
            draft = draft.with_reason(r);
        } else if already {
            draft = draft.with_reason("subject already revoked or absent; tombstone enforced");
        }
        let (event_id, receipt_rx) = self.audit.enqueue_pending_with_receipt(draft);
        self.audit
            .flush_queued_revocation(&event_id, receipt_rx, !already)
            .await
    }

    /// 跨快照、跨存储安全吊销 API Key：
    /// 在首个 `.await` 之前原子同步写入共享 `key_id` 墓碑并入队待补审计记录，随后撤销底层存储并冲刷落盘；
    /// 任何中途取消或存储报错都不会丢审计，存储报错时返回 `RevokedInLedgerButStoreFailed` 精确表达墓碑已生效。
    #[cfg(feature = "auth")]
    pub async fn revoke_api_key<R>(
        &self,
        scheme: impl Into<String>,
        revoker: &R,
        key_id: impl Into<String>,
        reason: Option<String>,
    ) -> Result<(bool, u64), RevokeAuditError<crate::auth::api_key::ApiKeyStoreError>>
    where
        R: crate::auth::api_key::ApiKeyRevoker + ?Sized,
    {
        let scheme = scheme.into();
        let key_id = key_id.into();
        crate::audit::audited_revoke_api_key_with_ledger(
            &self.revocation_ledger,
            &scheme,
            revoker,
            &self.audit,
            &key_id,
            reason,
        )
        .await
    }

    /// 取消安全且幂等地优雅关闭发布器（立即抢占任何卡住的在途发布事务）。
    pub async fn shutdown(&self) -> DrainReport {
        self.shutting_down.store(true, Ordering::Release);
        let _ = self.cmd_tx.send(PublisherCommand::Shutdown);

        let mut rx = self.shutdown_rx.clone();
        loop {
            if let Some(report) = rx.borrow().clone() {
                return report;
            }
            if rx.changed().await.is_err() {
                return rx.borrow().clone().unwrap_or_else(|| {
                    let active = self.current.load_full();
                    let remaining = active.active_leases();
                    DrainReport {
                        retired_version: active.version(),
                        outcome: DrainOutcome::TaskFailed {
                            remaining_leases: remaining,
                            reason: "publisher actor exited before delivering shutdown report"
                                .to_owned(),
                        },
                        module_shutdown: ModuleShutdownReport::default(),
                        module_shutdown_deferred: remaining > 0,
                        audit_persisted: false,
                        pending_audit_events: self.audit.pending_count(),
                    }
                });
            }
        }
    }
}
