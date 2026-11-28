use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex};

use tokio::sync::{Mutex as AsyncMutex, oneshot};

use crate::audit::{
    AuditError, AuditEventDraft, AuditOperation, AuditOutcome, AuditSink, RevokeAuditError,
};

const MAX_NON_MONOTONIC_RETRIES: usize = 2;
const MAX_OVERSIZED_DEGRADATIONS: usize = 2;
const TRUNCATED_SUFFIX: &str = "...[truncated]";

/// 待补队列入队时 `reason` 字段的安全字节上限，防止超长原因在默认 64 KiB sink 中触发 `EventTooLarge` 卡死队头。
pub const MAX_PENDING_REASON_BYTES: usize = 4 * 1024;
/// 待补队列入队时 `target` 字段的安全字节上限。
pub const MAX_PENDING_TARGET_BYTES: usize = 1024;

/// 滞留在 [`AuditSequencer`] 待补队列中的审计记录只读快照。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAuditRecord {
    pub draft: AuditEventDraft,
    /// 若此前曾尝试落盘，记录最近一次分配的序号以便关联审计补偿链路。
    pub last_attempted_seq: Option<u64>,
    /// 已尝试落盘的次数。
    pub attempts: u32,
    /// 最近一次落盘失败原因摘要。
    pub last_error: Option<String>,
}

struct PendingEntry {
    record: PendingAuditRecord,
    /// 仅在该记录最终确认落盘时通知等待者真实提交序号，失败时不消耗以便后续重试。
    receipt_tx: Option<oneshot::Sender<u64>>,
}

struct SequencerState {
    last_seq: u64,
    pending: VecDeque<PendingEntry>,
}

/// 统一审计序号分配器与取消安全待补队列。
///
/// 封装底层 [`AuditSink`]，保证：
/// 1. 序号使用 `checked_add(1)` 严格单调递增，达到 `u64::MAX` 时显式返回 [`AuditError::SequenceExhausted`]；
/// 2. 吊销等不可丢失事件可在生效后**同步**入队，永不因等待异步写锁被取消而丢失；
/// 3. 每次写入前均先冲刷待补队列，若某待补记录原有序号已落后于 sink，则自动用新严格递增序号
///    构造携带 `compensates_event_id` 的补偿事件，确保严格单调 sink 绝不拒收；
/// 4. 入队时对超长 `reason`/`target` 按 UTF-8 安全截断；若仍遭遇极小自定义上限 `EventTooLarge`，
///    自动降级为精简摘要补偿记录落盘，绝不永久阻塞队头。
pub struct AuditSequencer {
    sink: Arc<dyn AuditSink>,
    state: Arc<StdMutex<SequencerState>>,
    flush_lock: AsyncMutex<()>,
}

impl fmt::Debug for AuditSequencer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (last_seq, pending_count) = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (guard.last_seq, guard.pending.len())
        };
        f.debug_struct("AuditSequencer")
            .field("last_seq", &last_seq)
            .field("pending_count", &pending_count)
            .finish()
    }
}

impl AuditSequencer {
    /// 以指定初始历史最大序号构造审计序列器（全新日志传 `0`，恢复后传 `report.last_valid_seq.unwrap_or(0)`）。
    pub fn new(sink: Arc<dyn AuditSink>, initial_last_seq: u64) -> Self {
        Self {
            sink,
            state: Arc::new(StdMutex::new(SequencerState {
                last_seq: initial_last_seq,
                pending: VecDeque::new(),
            })),
            flush_lock: AsyncMutex::new(()),
        }
    }

    /// 同步读取当前已分配的最大审计序号。
    pub fn current_seq(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last_seq
    }

    /// 同步查询尚未确认落盘的待补审计事件数量。
    pub fn pending_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending
            .len()
    }

    /// 获取当前待补审计队列的只读快照，供告警与运维核对。
    pub fn pending_records(&self) -> Vec<PendingAuditRecord> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending
            .iter()
            .map(|entry| entry.record.clone())
            .collect()
    }

    /// 同步将审计草稿保底入队，返回该记录的唯一 `event_id`（入队前按安全上限 UTF-8 截断过长字段）。
    pub fn enqueue_pending(&self, draft: AuditEventDraft) -> String {
        let (event_id, _rx) = self.enqueue_pending_with_receipt(draft);
        event_id
    }

    pub(crate) fn enqueue_pending_with_receipt(
        &self,
        mut draft: AuditEventDraft,
    ) -> (String, oneshot::Receiver<u64>) {
        sanitize_draft_lengths(&mut draft);
        let event_id = draft.event_id.clone();
        let (tx, rx) = oneshot::channel();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.pending.push_back(PendingEntry {
            record: PendingAuditRecord {
                draft,
                last_attempted_seq: None,
                attempts: 0,
                last_error: None,
            },
            receipt_tx: Some(tx),
        });
        (event_id, rx)
    }

    /// 串行冲刷当前待补队列中的全部事件，返回本次新确认落盘的 `(event_id, seq)` 列表。
    pub async fn flush_pending(&self) -> Result<Vec<(String, u64)>, AuditError> {
        let _flush_guard = self.flush_lock.lock().await;
        self.flush_pending_locked().await
    }

    /// 先冲刷待补队列，再为当前草稿分配严格递增序号并持久化确认，返回确认落盘的序号。
    pub async fn append_next(&self, draft: AuditEventDraft) -> Result<u64, AuditError> {
        let _flush_guard = self.flush_lock.lock().await;
        self.flush_pending_locked().await?;

        for attempt in 0..=MAX_NON_MONOTONIC_RETRIES {
            let (prev_seq, next_seq) = {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let prev = guard.last_seq;
                let next = prev
                    .checked_add(1)
                    .ok_or(AuditError::SequenceExhausted { last_seq: prev })?;
                // 先推进占位再释放同步锁，确保在 await 被取消时下一笔不会复用同一序号。
                guard.last_seq = next;
                (prev, next)
            };

            let event = if attempt == 0 {
                draft.to_event(next_seq)
            } else {
                draft.to_compensation_event(next_seq)
            };

            match self.sink.append(event).await {
                Ok(()) => return Ok(next_seq),
                Err(AuditError::NonMonotonicSequence {
                    last_seq: sink_last,
                    ..
                }) if attempt < MAX_NON_MONOTONIC_RETRIES => {
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    guard.last_seq = guard.last_seq.max(sink_last);
                }
                Err(err) => {
                    if is_definitively_not_persisted(&err) {
                        let mut guard = self
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if guard.last_seq == next_seq {
                            guard.last_seq = prev_seq;
                        }
                    }
                    return Err(err);
                }
            }
        }

        unreachable!("retry loop always returns on final attempt")
    }

    /// 先同步保底入队，再尝试立即冲刷落盘；适用于不可丢失事件（如停机或吊销审计）。
    pub async fn enqueue_and_append(&self, draft: AuditEventDraft) -> Result<u64, AuditError> {
        let (_event_id, mut receipt_rx) = self.enqueue_pending_with_receipt(draft);
        match self.flush_pending().await {
            Ok(_) => receipt_rx.try_recv().map_err(|_| AuditError::WriterClosed {
                message: "queued audit event flushed without receipt".to_owned(),
            }),
            Err(err) => {
                if let Ok(committed_seq) = receipt_rx.try_recv() {
                    return Ok(committed_seq);
                }
                Err(err)
            }
        }
    }

    /// 安全优先、取消安全的审计吊销：先无锁使吊销生效，再同步入队并尝试立即落盘。
    pub async fn audited_revoke<F, Fut, E>(
        &self,
        subject: impl Into<String>,
        reason: Option<String>,
        revoke_op: F,
    ) -> Result<(bool, u64), RevokeAuditError<E>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<bool, E>>,
    {
        let target = subject.into();
        let revoked = revoke_op().await.map_err(RevokeAuditError::RevokeFailed)?;

        let mut draft =
            AuditEventDraft::new(AuditOperation::Revoke, target, AuditOutcome::Committed);
        if let Some(r) = reason {
            draft = draft.with_reason(r);
        } else if !revoked {
            draft = draft.with_reason("subject already revoked or absent; tombstone enforced");
        }

        // 吊销生效后立即同步入队，绝不把待补记录暴露在等待异步写锁的取消窗口内。
        let (event_id, receipt_rx) = self.enqueue_pending_with_receipt(draft);
        self.flush_queued_revocation(&event_id, receipt_rx, revoked)
            .await
    }

    pub(crate) async fn flush_queued_revocation<E>(
        &self,
        event_id: &str,
        mut receipt_rx: oneshot::Receiver<u64>,
        revoked: bool,
    ) -> Result<(bool, u64), RevokeAuditError<E>> {
        match self.flush_pending().await {
            Ok(_) => {
                let seq = receipt_rx.try_recv().map_err(|_| {
                    let fallback =
                        self.find_pending_record(event_id)
                            .unwrap_or_else(|| PendingAuditRecord {
                                draft: AuditEventDraft::new(
                                    AuditOperation::Revoke,
                                    "unknown",
                                    AuditOutcome::Committed,
                                )
                                .with_event_id(event_id.to_owned()),
                                last_attempted_seq: None,
                                attempts: 0,
                                last_error: Some("missing commit receipt".to_owned()),
                            });
                    RevokeAuditError::AuditAppendFailedAfterRevoke {
                        revoked,
                        pending_record: Box::new(fallback),
                        audit_error: AuditError::WriterClosed {
                            message: "queued revocation flushed without receipt".to_owned(),
                        },
                    }
                })?;
                Ok((revoked, seq))
            }
            Err(audit_error) => {
                if let Ok(committed_seq) = receipt_rx.try_recv() {
                    return Ok((revoked, committed_seq));
                }
                let pending_record =
                    self.find_pending_record(event_id)
                        .unwrap_or_else(|| PendingAuditRecord {
                            draft: AuditEventDraft::new(
                                AuditOperation::Revoke,
                                "unknown",
                                AuditOutcome::Committed,
                            )
                            .with_event_id(event_id.to_owned()),
                            last_attempted_seq: None,
                            attempts: 0,
                            last_error: Some(audit_error.to_string()),
                        });
                Err(RevokeAuditError::AuditAppendFailedAfterRevoke {
                    revoked,
                    pending_record: Box::new(pending_record),
                    audit_error,
                })
            }
        }
    }

    pub(crate) fn find_pending_record(&self, event_id: &str) -> Option<PendingAuditRecord> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending
            .iter()
            .find(|entry| entry.record.draft.event_id == event_id)
            .map(|entry| entry.record.clone())
    }

    async fn flush_pending_locked(&self) -> Result<Vec<(String, u64)>, AuditError> {
        let mut flushed = Vec::new();

        loop {
            let mut non_monotonic_retries = 0usize;
            let mut oversized_degradations = 0usize;
            loop {
                let next_attempt = {
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if guard.pending.is_empty() {
                        return Ok(flushed);
                    }

                    let prev_seq = guard.last_seq;
                    let next_seq = match prev_seq.checked_add(1) {
                        Some(seq) => seq,
                        None => {
                            let err = AuditError::SequenceExhausted { last_seq: prev_seq };
                            if let Some(front) = guard.pending.front_mut() {
                                front.record.last_error = Some(err.to_string());
                            }
                            return Err(err);
                        }
                    };

                    // 队头在确认落盘前绝不弹出；但先推进 last_seq 与 last_attempted_seq 占位，
                    // 保证取消后重投一定分配更新序号并自动携带 compensates_event_id。
                    guard.last_seq = next_seq;
                    let front = guard
                        .pending
                        .front_mut()
                        .expect("pending queue checked non-empty");
                    let is_compensation = front.record.last_attempted_seq.is_some();
                    let event = if is_compensation {
                        front.record.draft.to_compensation_event(next_seq)
                    } else {
                        front.record.draft.to_event(next_seq)
                    };
                    let event_id = front.record.draft.event_id.clone();
                    front.record.last_attempted_seq = Some(next_seq);
                    front.record.attempts = front.record.attempts.saturating_add(1);
                    (event_id, prev_seq, next_seq, event)
                };

                let (event_id, prev_seq, committed_seq, event) = next_attempt;
                match self.sink.append(event).await {
                    Ok(()) => {
                        let popped = {
                            let mut guard = self
                                .state
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            guard.pending.pop_front()
                        };
                        if let Some(mut entry) = popped {
                            if let Some(tx) = entry.receipt_tx.take() {
                                let _ = tx.send(committed_seq);
                            }
                        }
                        flushed.push((event_id, committed_seq));
                        break;
                    }
                    Err(AuditError::NonMonotonicSequence {
                        last_seq: sink_last,
                        attempted_seq,
                    }) if non_monotonic_retries < MAX_NON_MONOTONIC_RETRIES => {
                        non_monotonic_retries += 1;
                        let mut guard = self
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.last_seq = guard.last_seq.max(sink_last);
                        if let Some(front) = guard.pending.front_mut() {
                            front.record.last_error = Some(format!(
                                "sequence lagged behind sink (sink_last={sink_last}, attempted={attempted_seq}); compensating"
                            ));
                        }
                    }
                    Err(AuditError::EventTooLarge {
                        size_bytes,
                        max_bytes,
                    }) if oversized_degradations < MAX_OVERSIZED_DEGRADATIONS => {
                        oversized_degradations += 1;
                        let mut guard = self
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        // EventTooLarge 确凿未写盘，可安全回退占位序号并降级为精简摘要，防止死信永久阻塞队头。
                        if guard.last_seq == committed_seq {
                            guard.last_seq = prev_seq;
                        }
                        if let Some(front) = guard.pending.front_mut() {
                            degrade_oversized_draft(
                                &mut front.record.draft,
                                max_bytes,
                                oversized_degradations,
                            );
                            front.record.last_error = Some(format!(
                                "event ({size_bytes} bytes) exceeded sink limit ({max_bytes} bytes); degraded summary for retry"
                            ));
                        }
                    }
                    Err(err) => {
                        let mut guard = self
                            .state
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if let Some(front) = guard.pending.front_mut() {
                            front.record.last_error = Some(err.to_string());
                        }
                        return Err(err);
                    }
                }
            }
        }
    }
}

fn sanitize_draft_lengths(draft: &mut AuditEventDraft) {
    if draft.target.len() > MAX_PENDING_TARGET_BYTES {
        draft.target =
            truncate_utf8_with_suffix(&draft.target, MAX_PENDING_TARGET_BYTES, TRUNCATED_SUFFIX);
    }
    if let Some(reason) = &mut draft.reason {
        if reason.len() > MAX_PENDING_REASON_BYTES {
            *reason = truncate_utf8_with_suffix(reason, MAX_PENDING_REASON_BYTES, TRUNCATED_SUFFIX);
        }
    }
}

fn degrade_oversized_draft(draft: &mut AuditEventDraft, max_bytes: usize, stage: usize) {
    if stage == 1 {
        let target_cap = (max_bytes / 6).clamp(16, 128);
        if draft.target.len() > target_cap {
            draft.target = truncate_utf8_with_suffix(&draft.target, target_cap, "...");
        }
        draft.reason = Some("[truncated: oversized audit payload]".to_owned());
    } else {
        // 极限精简模式：移除 reason 并大幅收紧 target，以适配极小自定义单条字节上限。
        let target_cap = (max_bytes / 8).clamp(8, 32);
        if draft.target.len() > target_cap {
            draft.target = truncate_utf8_with_suffix(&draft.target, target_cap, "...");
        }
        draft.reason = None;
    }
}

/// 按 UTF-8 字符边界安全截断字符串并附加后缀，确保输出总字节数严格 `<= max_bytes`。
pub(crate) fn truncate_utf8_with_suffix(input: &str, max_bytes: usize, suffix: &str) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    if max_bytes <= suffix.len() {
        let mut end = max_bytes;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        return input[..end].to_owned();
    }
    let mut prefix_end = max_bytes - suffix.len();
    while prefix_end > 0 && !input.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let mut out = String::with_capacity(prefix_end + suffix.len());
    out.push_str(&input[..prefix_end]);
    out.push_str(suffix);
    out
}

fn is_definitively_not_persisted(err: &AuditError) -> bool {
    matches!(
        err,
        AuditError::Io { .. }
            | AuditError::Serialization { .. }
            | AuditError::SequenceExhausted { .. }
            | AuditError::EventTooLarge { .. }
            | AuditError::DuplicateWriter { .. }
            | AuditError::Quarantined { .. }
            | AuditError::WriterClosed { .. }
            | AuditError::InjectedFailure { .. }
            | AuditError::TaskJoin { .. }
    )
}
