use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::audit::{AuditEventDraft, AuditOperation, AuditOutcome, AuditSequencer};
use crate::module::ModuleShutdownReport;
use crate::reload::snapshot::{RuntimeSnapshot, SnapshotVersion};
use crate::reload::{DrainOutcome, DrainReport, ReloadConfig};

const AUDIT_FLUSH_MAX_WAIT: Duration = Duration::from_secs(2);

/// 保证排空后台任务在任何路径（含极端取消/展开）退出时都会向 `watch` 发送真实故障回执，
/// 绝不伪装为 `TimedOutForced { active_at_timeout: 0, remaining_after_grace: 0 }`。
pub(super) struct DrainChannelGuard {
    snapshot: Arc<RuntimeSnapshot>,
    audit: Arc<AuditSequencer>,
    tx: Option<watch::Sender<Option<DrainReport>>>,
}

impl DrainChannelGuard {
    pub(super) fn new(
        snapshot: Arc<RuntimeSnapshot>,
        audit: Arc<AuditSequencer>,
        tx: watch::Sender<Option<DrainReport>>,
    ) -> Self {
        Self {
            snapshot,
            audit,
            tx: Some(tx),
        }
    }

    pub(super) fn finish(mut self, report: DrainReport) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(report));
        }
    }
}

impl Drop for DrainChannelGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let remaining = self.snapshot.active_leases();
            let _ = tx.send(Some(DrainReport {
                retired_version: self.snapshot.version(),
                outcome: DrainOutcome::TaskFailed {
                    remaining_leases: remaining,
                    reason: "snapshot drain background task terminated abnormally".to_owned(),
                },
                module_shutdown: ModuleShutdownReport::default(),
                module_shutdown_deferred: remaining > 0,
                audit_persisted: false,
                pending_audit_events: self.audit.pending_count(),
            }));
        }
    }
}

/// 失败或被取消的候选快照安全清理：
/// 绝不在探活派生的活跃租约仍 > 0 时直接调用 `on_shutdown`；先置退役位并在有界窗口内排空租约，
/// 超时则广播强制取消；宽限期结束后若仍有未收敛租约，挂起后台延迟回收直至租约归零后再执行模块停机。
pub(super) async fn drain_abandoned_snapshot(
    snapshot: Arc<RuntimeSnapshot>,
    config: &ReloadConfig,
) {
    snapshot.leases().mark_draining();
    if snapshot.active_leases() > 0 {
        let drained =
            tokio::time::timeout(config.drain_timeout, snapshot.leases().wait_for_zero()).await;
        if drained.is_err() && snapshot.active_leases() > 0 {
            snapshot.leases().trigger_force_cancel();
            let _ =
                tokio::time::timeout(config.force_cancel_grace, snapshot.leases().wait_for_zero())
                    .await;
        }
    }

    if snapshot.active_leases() == 0 {
        let _ = snapshot
            .modules()
            .shutdown(config.module_shutdown_timeout)
            .await;
    } else {
        let deferred_snap = Arc::clone(&snapshot);
        let shutdown_timeout = config.module_shutdown_timeout;
        tokio::spawn(async move {
            deferred_snap.leases().wait_for_zero().await;
            let _ = deferred_snap.modules().shutdown(shutdown_timeout).await;
        });
    }
}

/// 退役快照排空主流程：
/// 1. 置 `RETIRED_BIT` 并在 `drain_timeout` 内等待在途请求/流/升级连接自然归零；
/// 2. 超时则广播强制取消信号，并在 `force_cancel_grace` 内等待连接写路径与升级 I/O 中止释放；
/// 3. 若宽限期结束后仍有残余租约（`remaining_after_grace > 0`），**绝不提前调用 `on_shutdown`**，
///    而是返回 `DrainOutcome::TimedOutUnconverged` 并挂起延迟回收任务待残余租约归零后再安全停机模块；
/// 4. 停机审计事件先同步入队再限时冲刷，落盘失败或挂起均不会丢事件也不阻塞回执返回。
pub(super) async fn drain_retired_snapshot(
    snapshot: Arc<RuntimeSnapshot>,
    config: ReloadConfig,
    audit: Arc<AuditSequencer>,
) -> DrainReport {
    let version = snapshot.version();
    snapshot.leases().mark_draining();

    let outcome =
        match tokio::time::timeout(config.drain_timeout, snapshot.leases().wait_for_zero()).await {
            Ok(()) => DrainOutcome::Clean,
            Err(_elapsed) => {
                let active_at_timeout = snapshot.active_leases();
                snapshot.leases().trigger_force_cancel();
                let _ = tokio::time::timeout(
                    config.force_cancel_grace,
                    snapshot.leases().wait_for_zero(),
                )
                .await;
                let remaining_after_grace = snapshot.active_leases();
                if remaining_after_grace == 0 {
                    DrainOutcome::TimedOutForced {
                        active_at_timeout,
                        remaining_after_grace: 0,
                    }
                } else {
                    DrainOutcome::TimedOutUnconverged {
                        active_at_timeout,
                        remaining_after_grace,
                    }
                }
            }
        };

    if let DrainOutcome::TimedOutUnconverged {
        active_at_timeout,
        remaining_after_grace,
    } = outcome
    {
        let reason = format!(
            "drain timed out without convergence; deferring module shutdown until remaining leases drop to zero (active_at_timeout={active_at_timeout}, remaining_after_grace={remaining_after_grace})"
        );
        let (audit_persisted, pending_audit_events) = enqueue_and_try_flush_shutdown_audit(
            &audit,
            version,
            AuditOutcome::Failed,
            reason,
            config.module_shutdown_timeout,
        )
        .await;

        // 挂起延迟回收任务：直到所有残余租约真实归零后才安全执行模块逆序 `on_shutdown`。
        let deferred_snap = Arc::clone(&snapshot);
        let deferred_cfg = config.clone();
        let deferred_audit = Arc::clone(&audit);
        tokio::spawn(async move {
            deferred_snap.leases().wait_for_zero().await;
            let module_shutdown = deferred_snap
                .modules()
                .shutdown(deferred_cfg.module_shutdown_timeout)
                .await;
            let deferred_ok = module_shutdown.is_clean();
            let deferred_outcome = if deferred_ok {
                AuditOutcome::Completed
            } else {
                AuditOutcome::Failed
            };
            let deferred_reason = format!(
                "deferred module shutdown completed after residual leases reached zero (module_errors={}, panicked_tasks={}, stuck_tasks={}, skipped_providers={}, task_panicked={})",
                module_shutdown.module_errors.len(),
                module_shutdown.task_report.panicked,
                module_shutdown.task_report.stuck_tasks.len(),
                module_shutdown.skipped_due_to_stuck_dependents.len(),
                module_shutdown.shutdown_task_panicked,
            );
            let _ = enqueue_and_try_flush_shutdown_audit(
                &deferred_audit,
                version,
                deferred_outcome,
                deferred_reason,
                deferred_cfg.module_shutdown_timeout,
            )
            .await;
        });

        return DrainReport {
            retired_version: version,
            outcome: DrainOutcome::TimedOutUnconverged {
                active_at_timeout,
                remaining_after_grace,
            },
            module_shutdown: ModuleShutdownReport::default(),
            module_shutdown_deferred: true,
            audit_persisted,
            pending_audit_events,
        };
    }

    let module_shutdown = snapshot
        .modules()
        .shutdown(config.module_shutdown_timeout)
        .await;

    let drain_summary = match &outcome {
        DrainOutcome::Clean => {
            if module_shutdown.is_clean() {
                "drained cleanly".to_owned()
            } else {
                format!(
                    "drained cleanly but module/task shutdown reported failures (module_errors={}, panicked_tasks={}, stuck_tasks={}, skipped_providers={}, task_panicked={})",
                    module_shutdown.module_errors.len(),
                    module_shutdown.task_report.panicked,
                    module_shutdown.task_report.stuck_tasks.len(),
                    module_shutdown.skipped_due_to_stuck_dependents.len(),
                    module_shutdown.shutdown_task_panicked,
                )
            }
        }
        DrainOutcome::TimedOutForced {
            active_at_timeout,
            remaining_after_grace,
        } => format!(
            "drain timed out; forced cancel converged (active_at_timeout={active_at_timeout}, remaining_after_grace={remaining_after_grace}, module_errors={}, panicked_tasks={}, stuck_tasks={}, skipped_providers={}, task_panicked={})",
            module_shutdown.module_errors.len(),
            module_shutdown.task_report.panicked,
            module_shutdown.task_report.stuck_tasks.len(),
            module_shutdown.skipped_due_to_stuck_dependents.len(),
            module_shutdown.shutdown_task_panicked,
        ),
        DrainOutcome::TimedOutUnconverged { .. } | DrainOutcome::TaskFailed { .. } => {
            unreachable!("handled before immediate module shutdown")
        }
    };

    let audit_outcome = if matches!(outcome, DrainOutcome::Clean) && module_shutdown.is_clean() {
        AuditOutcome::Completed
    } else {
        AuditOutcome::Failed
    };

    let (audit_persisted, pending_audit_events) = enqueue_and_try_flush_shutdown_audit(
        &audit,
        version,
        audit_outcome,
        drain_summary,
        config.module_shutdown_timeout,
    )
    .await;

    DrainReport {
        retired_version: version,
        outcome,
        module_shutdown,
        module_shutdown_deferred: false,
        audit_persisted,
        pending_audit_events,
    }
}

async fn enqueue_and_try_flush_shutdown_audit(
    audit: &Arc<AuditSequencer>,
    version: SnapshotVersion,
    audit_outcome: AuditOutcome,
    reason: String,
    module_shutdown_timeout: Duration,
) -> (bool, usize) {
    let draft = AuditEventDraft::new(
        AuditOperation::ModuleShutdown,
        format!("snapshot:{version}"),
        audit_outcome,
    )
    .with_target_version(version.as_u64())
    .with_reason(reason);

    // 先同步压入待补队列保底，再在有界窗口内尝试冲刷：即使落盘失败或 sink 挂起也不会丢事件或阻塞排空回执。
    let event_id = audit.enqueue_pending(draft);
    let flush_budget = module_shutdown_timeout.min(AUDIT_FLUSH_MAX_WAIT);
    let persisted = match tokio::time::timeout(flush_budget, audit.flush_pending()).await {
        Ok(Ok(flushed)) => {
            flushed.iter().any(|(id, _)| id == &event_id)
                || !audit
                    .pending_records()
                    .iter()
                    .any(|rec| rec.draft.event_id == event_id)
        }
        Ok(Err(_)) | Err(_) => false,
    };
    let pending_count = audit.pending_count();
    (persisted, pending_count)
}
