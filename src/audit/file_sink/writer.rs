use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, mpsc};
use std::thread::JoinHandle;
#[cfg(test)]
use std::time::Duration;

use tokio::sync::oneshot;

use crate::audit::file_sink::lock::{
    OsWriterLockGuard, WriterRegistryGuard, compute_writer_identity,
};
use crate::audit::file_sink::scanner::scan_file_handle;
use crate::audit::file_sink::{
    AuditRecoveryReport, QuarantineReason, QuarantineState, UncertainCommit,
};
use crate::audit::{AuditError, AuditEvent};

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) enum TestWriterFault {
    None,
    PartialWriteFail,
    PartialWriteAndRollbackFail,
    SyncDataFail,
    AppendDelay(Duration),
    TruncateDelay(Duration),
}

pub(super) enum WriterCommand {
    Append {
        event: AuditEvent,
        reply: oneshot::Sender<Result<(), AuditError>>,
    },
    RecoverAndVerify {
        reply: oneshot::Sender<Result<AuditRecoveryReport, AuditError>>,
    },
    TruncateCorruptedTail {
        reply: oneshot::Sender<Result<AuditRecoveryReport, AuditError>>,
    },
    Reconcile {
        reply: oneshot::Sender<Result<AuditRecoveryReport, AuditError>>,
    },
    #[cfg(test)]
    SetTestFault {
        fault: TestWriterFault,
        reply: oneshot::Sender<()>,
    },
}

pub(super) struct WriterSharedSnapshot {
    pub(super) last_seq: AtomicU64,
    pub(super) committed_offset: AtomicU64,
    pub(super) quarantined: AtomicBool,
    pub(super) corrupted_tail_pending: AtomicBool,
    pub(super) quarantine_state: StdMutex<Option<QuarantineState>>,
}

impl WriterSharedSnapshot {
    fn new(
        last_seq: u64,
        committed_offset: u64,
        corrupted_tail_pending: bool,
        quarantine: Option<QuarantineState>,
    ) -> Self {
        Self {
            last_seq: AtomicU64::new(last_seq),
            committed_offset: AtomicU64::new(committed_offset),
            quarantined: AtomicBool::new(quarantine.is_some()),
            corrupted_tail_pending: AtomicBool::new(corrupted_tail_pending),
            quarantine_state: StdMutex::new(quarantine),
        }
    }

    fn sync_from(&self, state: &WriterLoopState) {
        self.last_seq.store(state.last_seq, Ordering::Release);
        self.committed_offset
            .store(state.committed_offset, Ordering::Release);
        self.corrupted_tail_pending
            .store(state.corrupted_tail_pending, Ordering::Release);
        self.quarantined
            .store(state.quarantine.is_some(), Ordering::Release);
        *self
            .quarantine_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = state.quarantine.clone();
    }
}

pub(super) struct JsonlWriterHandle {
    tx: StdMutex<Option<mpsc::Sender<WriterCommand>>>,
    thread: StdMutex<Option<JoinHandle<()>>>,
    closing: Arc<AtomicBool>,
}

impl JsonlWriterHandle {
    pub(super) fn send(&self, cmd: WriterCommand) -> Result<(), AuditError> {
        let guard = self
            .tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(tx) = guard.as_ref() else {
            return Err(AuditError::WriterClosed {
                message: "audit writer handle is shutting down".to_owned(),
            });
        };
        tx.send(cmd).map_err(|_| AuditError::WriterClosed {
            message: "audit writer thread terminated unexpectedly".to_owned(),
        })
    }
}

impl Drop for JsonlWriterHandle {
    fn drop(&mut self) {
        // 先置 closing 并关闭发送端，驱动写线程排空已入队事务后自行退出并释放 OS 锁与注册表。
        self.closing.store(true, Ordering::Release);
        {
            let mut tx_guard = self
                .tx
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = tx_guard.take();
        }
        let handle = {
            let mut th_guard = self
                .thread
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            th_guard.take()
        };
        if let Some(join_handle) = handle {
            // 严禁在 Tokio runtime worker 线程上同步阻塞 `thread.join()`；
            // 写线程退出时会自动释放 OS 锁并唤醒 `WriterRegistryGuard` 的 Condvar。
            if tokio::runtime::Handle::try_current().is_err() {
                let _ = join_handle.join();
            }
        }
    }
}

pub(super) struct OpenedWriter {
    pub(super) path: PathBuf,
    pub(super) canonical_path: PathBuf,
    pub(super) handle: JsonlWriterHandle,
    pub(super) shared: Arc<WriterSharedSnapshot>,
    pub(super) report: AuditRecoveryReport,
}

struct WriterLoopState {
    file: File,
    last_seq: u64,
    committed_offset: u64,
    corrupted_tail_pending: bool,
    quarantine: Option<QuarantineState>,
    max_event_bytes: usize,
    max_recovery_line_bytes: usize,
    #[cfg(test)]
    test_fault: TestWriterFault,
}

pub(super) fn open_writer_sync(
    path: PathBuf,
    max_event_bytes: usize,
    max_recovery_line_bytes: usize,
) -> Result<OpenedWriter, AuditError> {
    if max_event_bytes == 0
        || max_recovery_line_bytes == 0
        || max_event_bytes > max_recovery_line_bytes
    {
        return Err(AuditError::io(format!(
            "invalid audit limits: max_event_bytes ({max_event_bytes}) must be in 1..={max_recovery_line_bytes}"
        )));
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| AuditError::io(format!("create audit dir failed: {e}")))?;
        }
    }

    // 同时以 read+write 且显式 truncate(false) 打开，避免 Windows 下 `.append(true)` 仅含 FILE_APPEND_DATA 导致无法 set_len 回滚/截断。
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| AuditError::io(format!("open audit file failed: {e}")))?;

    let canonical_path = std::fs::canonicalize(&path)
        .map_err(|e| AuditError::io(format!("canonicalize audit path failed: {e}")))?;

    let identity = compute_writer_identity(&canonical_path, &file)?;

    // 1. 先取得进程内唯一写者槽位（若旧写者正异步收尾则优雅等待其释锁）；
    let (registry_guard, closing_flag) = WriterRegistryGuard::acquire(identity, &canonical_path)?;

    // 2. 再取得 OS 级跨进程与硬链接独占锁。
    let os_lock_guard = OsWriterLockGuard::acquire(&canonical_path, &file)?;

    let report = scan_file_handle(&mut file, max_recovery_line_bytes)?;
    let last_seq = report.last_valid_seq.unwrap_or(0);
    let committed_offset = report.committed_offset;
    let corrupted_tail_pending = report.has_corrupted_tail();
    let quarantine = quarantine_from_report(&report);

    let shared = Arc::new(WriterSharedSnapshot::new(
        last_seq,
        committed_offset,
        corrupted_tail_pending,
        quarantine.clone(),
    ));

    let state = WriterLoopState {
        file,
        last_seq,
        committed_offset,
        corrupted_tail_pending,
        quarantine,
        max_event_bytes,
        max_recovery_line_bytes,
        #[cfg(test)]
        test_fault: TestWriterFault::None,
    };

    let (tx, rx) = mpsc::channel::<WriterCommand>();
    let shared_for_thread = Arc::clone(&shared);
    let thread = std::thread::Builder::new()
        .name("kastron-audit-writer".to_owned())
        .spawn(move || {
            // 显式保持退出顺序：先关闭主文件句柄 -> 释放 OS 锁 -> 移出进程内注册表并唤醒等待者。
            let _registry_guard = registry_guard;
            let _os_lock_guard = os_lock_guard;
            run_writer_loop(rx, state, shared_for_thread);
            drop(_os_lock_guard);
            drop(_registry_guard);
        })
        .map_err(|e| AuditError::io(format!("spawn audit writer thread failed: {e}")))?;

    Ok(OpenedWriter {
        path,
        canonical_path,
        handle: JsonlWriterHandle {
            tx: StdMutex::new(Some(tx)),
            thread: StdMutex::new(Some(thread)),
            closing: closing_flag,
        },
        shared,
        report,
    })
}

fn run_writer_loop(
    rx: mpsc::Receiver<WriterCommand>,
    mut state: WriterLoopState,
    shared: Arc<WriterSharedSnapshot>,
) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WriterCommand::Append { event, reply } => {
                let res = handle_append(&mut state, event);
                shared.sync_from(&state);
                let _ = reply.send(res);
            }
            WriterCommand::RecoverAndVerify { reply } => {
                let res = handle_recover_and_verify(&mut state);
                shared.sync_from(&state);
                let _ = reply.send(res);
            }
            WriterCommand::TruncateCorruptedTail { reply } => {
                let res = handle_truncate_tail(&mut state);
                shared.sync_from(&state);
                let _ = reply.send(res);
            }
            WriterCommand::Reconcile { reply } => {
                let res = handle_reconcile(&mut state);
                shared.sync_from(&state);
                let _ = reply.send(res);
            }
            #[cfg(test)]
            WriterCommand::SetTestFault { fault, reply } => {
                state.test_fault = fault;
                let _ = reply.send(());
            }
        }
    }
    drop(state);
}

fn handle_recover_and_verify(
    state: &mut WriterLoopState,
) -> Result<AuditRecoveryReport, AuditError> {
    let report = scan_file_handle(&mut state.file, state.max_recovery_line_bytes)?;
    state.corrupted_tail_pending = report.has_corrupted_tail();

    // 保留更严重的 SyncUncertain 现场不被只读校验覆盖，但一旦发现任何损坏或长度漂移必须立即隔离写者。
    let is_sync_uncertain = state
        .quarantine
        .as_ref()
        .is_some_and(|q| q.reason == QuarantineReason::SyncUncertain);
    if !is_sync_uncertain {
        if !report.is_clean() {
            state.quarantine = quarantine_from_report(&report);
        } else if report.total_file_bytes != state.committed_offset {
            state.quarantine = Some(QuarantineState {
                reason: QuarantineReason::ExternalModification,
                committed_offset: state.committed_offset,
                last_confirmed_seq: state.last_seq,
                detail: format!(
                    "recover_and_verify detected file length drift (expected={}, actual={}); call reconcile() before resuming writes",
                    state.committed_offset, report.total_file_bytes
                ),
                uncertain_commit: None,
            });
        }
    }
    Ok(report)
}

fn handle_append(state: &mut WriterLoopState, event: AuditEvent) -> Result<(), AuditError> {
    if let Some(q) = &state.quarantine {
        return Err(AuditError::Quarantined {
            reason: q.reason,
            detail: q.detail.clone(),
        });
    }

    if event.seq <= state.last_seq {
        return Err(AuditError::NonMonotonicSequence {
            last_seq: state.last_seq,
            attempted_seq: event.seq,
        });
    }

    // 序列化与体积上限校验全部在单一写者线程内完成，避免调用方大载荷撑爆内存或乱序。
    let mut line = serde_json::to_string(&event).map_err(|e| AuditError::Serialization {
        message: e.to_string(),
    })?;
    line.push('\n');
    let bytes = line.into_bytes();
    if bytes.len() > state.max_event_bytes {
        return Err(AuditError::EventTooLarge {
            size_bytes: bytes.len(),
            max_bytes: state.max_event_bytes,
        });
    }

    // 写前核对文件长度与已验证偏移一致，防止外部进程截断/篡改后继续盲目追加。
    let actual_len = state
        .file
        .metadata()
        .map_err(|e| AuditError::io(format!("stat audit file failed: {e}")))?
        .len();
    if actual_len != state.committed_offset {
        let detail = format!(
            "audit file length drifted from committed_offset (expected={}, actual={actual_len}); refusing blind append",
            state.committed_offset
        );
        state.quarantine = Some(QuarantineState {
            reason: QuarantineReason::ExternalModification,
            committed_offset: state.committed_offset,
            last_confirmed_seq: state.last_seq,
            detail: detail.clone(),
            uncertain_commit: None,
        });
        return Err(AuditError::Quarantined {
            reason: QuarantineReason::ExternalModification,
            detail,
        });
    }

    state
        .file
        .seek(SeekFrom::Start(state.committed_offset))
        .map_err(|e| AuditError::io(format!("seek audit file to committed offset failed: {e}")))?;

    #[cfg(test)]
    if let TestWriterFault::AppendDelay(delay) = state.test_fault {
        std::thread::sleep(delay);
    }

    let write_result = perform_write_and_flush(state, &bytes);
    if let Err(write_err) = write_result {
        // 发生部分写或刷写错误后，立即尝试截回 committed_offset 并 sync_data 恢复洁净态。
        let rollback_res = perform_rollback(state);
        match rollback_res {
            Ok(()) => {
                return Err(AuditError::io(format!(
                    "write audit line failed (rolled back cleanly to offset {}): {write_err}",
                    state.committed_offset
                )));
            }
            Err(rollback_err) => {
                let detail = format!(
                    "write failed ({write_err}) and rollback to offset {} failed ({rollback_err})",
                    state.committed_offset
                );
                state.quarantine = Some(QuarantineState {
                    reason: QuarantineReason::WriteRollbackFailed,
                    committed_offset: state.committed_offset,
                    last_confirmed_seq: state.last_seq,
                    detail: detail.clone(),
                    uncertain_commit: None,
                });
                state.corrupted_tail_pending = true;
                return Err(AuditError::Quarantined {
                    reason: QuarantineReason::WriteRollbackFailed,
                    detail,
                });
            }
        }
    }

    // write_all + flush 已成功，若 sync_data 失败则磁盘落盘结果不确定，严禁回滚为干净或盲目重试同序号。
    if let Err(sync_err) = perform_sync_data(state) {
        let uncertain = UncertainCommit {
            seq: event.seq,
            event_id: event.event_id.clone(),
            offset_before_write: state.committed_offset,
            bytes_written: bytes.len(),
            error: sync_err.clone(),
        };
        let detail = format!(
            "sync_data failed after writing {} bytes for seq={} at offset {}; call reconcile() to verify durable state",
            bytes.len(),
            event.seq,
            state.committed_offset
        );
        state.quarantine = Some(QuarantineState {
            reason: QuarantineReason::SyncUncertain,
            committed_offset: state.committed_offset,
            last_confirmed_seq: state.last_seq,
            detail,
            uncertain_commit: Some(uncertain),
        });
        return Err(AuditError::SyncUncertain {
            seq: event.seq,
            event_id: event.event_id,
            committed_offset: state.committed_offset,
            message: sync_err,
        });
    }

    state.committed_offset = state.committed_offset.saturating_add(bytes.len() as u64);
    state.last_seq = event.seq;
    Ok(())
}

fn perform_write_and_flush(state: &mut WriterLoopState, bytes: &[u8]) -> Result<(), String> {
    #[cfg(test)]
    match state.test_fault {
        TestWriterFault::PartialWriteFail | TestWriterFault::PartialWriteAndRollbackFail => {
            let half = (bytes.len() / 2).max(1);
            let _ = state.file.write_all(&bytes[..half]);
            let _ = state.file.flush();
            return Err("injected partial write failure".to_owned());
        }
        _ => {}
    }

    state
        .file
        .write_all(bytes)
        .map_err(|e| format!("write_all failed: {e}"))?;
    state
        .file
        .flush()
        .map_err(|e| format!("flush failed: {e}"))?;
    Ok(())
}

fn perform_rollback(state: &mut WriterLoopState) -> Result<(), String> {
    #[cfg(test)]
    if matches!(
        state.test_fault,
        TestWriterFault::PartialWriteAndRollbackFail
    ) {
        state.test_fault = TestWriterFault::None;
        return Err("injected rollback set_len failure".to_owned());
    }

    #[cfg(test)]
    if matches!(state.test_fault, TestWriterFault::PartialWriteFail) {
        state.test_fault = TestWriterFault::None;
    }

    state
        .file
        .set_len(state.committed_offset)
        .map_err(|e| format!("set_len failed: {e}"))?;
    state
        .file
        .seek(SeekFrom::Start(state.committed_offset))
        .map_err(|e| format!("seek after rollback failed: {e}"))?;
    state
        .file
        .sync_data()
        .map_err(|e| format!("sync_data after rollback failed: {e}"))?;
    Ok(())
}

fn perform_sync_data(state: &mut WriterLoopState) -> Result<(), String> {
    #[cfg(test)]
    if matches!(state.test_fault, TestWriterFault::SyncDataFail) {
        state.test_fault = TestWriterFault::None;
        return Err("injected sync_data failure".to_owned());
    }

    state
        .file
        .sync_data()
        .map_err(|e| format!("fsync audit file failed: {e}"))
}

fn handle_truncate_tail(state: &mut WriterLoopState) -> Result<AuditRecoveryReport, AuditError> {
    let prev_quarantine_reason = state.quarantine.as_ref().map(|q| q.reason);
    if prev_quarantine_reason == Some(QuarantineReason::SyncUncertain) {
        return Err(AuditError::Quarantined {
            reason: QuarantineReason::SyncUncertain,
            detail: "cannot clear SyncUncertain quarantine via truncate_corrupted_tail(); call reconcile() to explicitly verify durable state".to_owned(),
        });
    }

    #[cfg(test)]
    if let TestWriterFault::TruncateDelay(delay) = state.test_fault {
        std::thread::sleep(delay);
    }

    let report = scan_file_handle(&mut state.file, state.max_recovery_line_bytes)?;
    // 若因外部截断/重写触发 ExternalModification 且不存在可截断的损坏尾行，严禁静默解除隔离或回退序号，必须显式 reconcile()。
    if prev_quarantine_reason == Some(QuarantineReason::ExternalModification)
        && report.corrupted_tail.is_none()
    {
        return Err(AuditError::Quarantined {
            reason: QuarantineReason::ExternalModification,
            detail: "cannot clear ExternalModification quarantine without a corrupted tail via truncate_corrupted_tail(); call reconcile() to explicitly verify durable state".to_owned(),
        });
    }

    let expected_offset_before_truncate = state.committed_offset;
    if let Some(tail) = &report.corrupted_tail {
        state
            .file
            .set_len(tail.byte_offset)
            .map_err(|e| AuditError::io(format!("truncate audit tail failed: {e}")))?;
        state
            .file
            .seek(SeekFrom::Start(tail.byte_offset))
            .map_err(|e| AuditError::io(format!("seek after tail truncate failed: {e}")))?;
        state
            .file
            .sync_data()
            .map_err(|e| AuditError::io(format!("sync truncated audit file failed: {e}")))?;
    }

    let after = scan_file_handle(&mut state.file, state.max_recovery_line_bytes)?;
    apply_verified_report(state, &after);

    // 若外部修改既篡改了历史区间又追加了坏尾（截尾后未回到原 committed_offset），维持 ExternalModification 隔离直至显式 reconcile()。
    if prev_quarantine_reason == Some(QuarantineReason::ExternalModification)
        && after.committed_offset != expected_offset_before_truncate
    {
        let detail = format!(
            "external modification altered committed prefix (expected_offset={expected_offset_before_truncate}, post_truncate_offset={}); call reconcile() to explicitly acknowledge",
            after.committed_offset
        );
        state.quarantine = Some(QuarantineState {
            reason: QuarantineReason::ExternalModification,
            committed_offset: after.committed_offset,
            last_confirmed_seq: state.last_seq,
            detail: detail.clone(),
            uncertain_commit: None,
        });
        return Err(AuditError::Quarantined {
            reason: QuarantineReason::ExternalModification,
            detail,
        });
    }

    Ok(after)
}

fn handle_reconcile(state: &mut WriterLoopState) -> Result<AuditRecoveryReport, AuditError> {
    state
        .file
        .sync_data()
        .map_err(|e| AuditError::io(format!("sync audit file during reconcile failed: {e}")))?;
    let report = scan_file_handle(&mut state.file, state.max_recovery_line_bytes)?;
    apply_verified_report(state, &report);
    Ok(report)
}

fn apply_verified_report(state: &mut WriterLoopState, report: &AuditRecoveryReport) {
    // 严格保持单调高水位，防止外部截断或核对过程导致已确认序号倒退。
    state.last_seq = state.last_seq.max(report.last_valid_seq.unwrap_or(0));
    state.committed_offset = report.committed_offset;
    state.corrupted_tail_pending = report.has_corrupted_tail();
    state.quarantine = quarantine_from_report(report);
}

fn quarantine_from_report(report: &AuditRecoveryReport) -> Option<QuarantineState> {
    let has_tail = report.has_corrupted_tail();
    let has_middle = report.has_corrupted_middle();
    if !has_tail && !has_middle {
        return None;
    }

    let (reason, detail) = match (has_middle, has_tail) {
        (true, true) => (
            QuarantineReason::CorruptedMiddleAndTail,
            format!(
                "audit log has {} corrupted middle line(s) and a corrupted tail; truncate tail and rotate/archive log before resuming writes",
                report.total_corrupted_middle_count()
            ),
        ),
        (true, false) => (
            QuarantineReason::CorruptedMiddleLines,
            format!(
                "audit log has {} corrupted middle line(s); blind append is prohibited until archived/rotated",
                report.total_corrupted_middle_count()
            ),
        ),
        (false, true) => (
            QuarantineReason::CorruptedTail,
            "audit log has an unresolved corrupted tail; call truncate_corrupted_tail() before appending".to_owned(),
        ),
        (false, false) => unreachable!(),
    };

    Some(QuarantineState {
        reason,
        committed_offset: report.committed_offset,
        last_confirmed_seq: report.last_valid_seq.unwrap_or(0),
        detail,
        uncertain_commit: None,
    })
}
