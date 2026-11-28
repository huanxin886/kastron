use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub mod file_sink;
pub mod sequencer;
#[cfg(test)]
mod tests;

pub use file_sink::{
    AuditEventReader, AuditLogEntry, AuditRecoveryReport, CorruptedLineInfo,
    DEFAULT_MAX_CORRUPTED_RECORDS, DEFAULT_MAX_EVENT_BYTES, DEFAULT_MAX_RECOVERY_LINE_BYTES,
    JsonlFileAuditSink, QuarantineReason, QuarantineState, UncertainCommit,
};
pub use sequencer::{AuditSequencer, PendingAuditRecord};

static EVENT_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 审计操作类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOperation {
    Publish,
    Rollback,
    Revoke,
    ModuleShutdown,
}

/// 审计结果状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Committed,
    Rejected,
    Completed,
    Failed,
}

/// 结构化审计事件记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    pub timestamp_utc: String,
    pub operation: AuditOperation,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<u64>,
    pub outcome: AuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compensates_event_id: Option<String>,
}

impl AuditEvent {
    pub fn new(
        seq: u64,
        operation: AuditOperation,
        target: impl Into<String>,
        outcome: AuditOutcome,
    ) -> Self {
        Self {
            seq,
            event_id: Some(generate_event_id()),
            timestamp_utc: format_now_rfc3339_utc(),
            operation,
            target: target.into(),
            target_version: None,
            outcome,
            reason: None,
            compensates_event_id: None,
        }
    }

    pub fn with_event_id(mut self, event_id: impl Into<String>) -> Self {
        self.event_id = Some(event_id.into());
        self
    }

    pub fn with_target_version(mut self, version: u64) -> Self {
        self.target_version = Some(version);
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn with_compensates_event_id(mut self, original_event_id: impl Into<String>) -> Self {
        self.compensates_event_id = Some(original_event_id.into());
        self
    }
}

/// 待 [`AuditSequencer`] 统一配号并持久化确认的审计事件草稿。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEventDraft {
    pub event_id: String,
    pub timestamp_utc: String,
    pub operation: AuditOperation,
    pub target: String,
    pub target_version: Option<u64>,
    pub outcome: AuditOutcome,
    pub reason: Option<String>,
}

impl AuditEventDraft {
    pub fn new(
        operation: AuditOperation,
        target: impl Into<String>,
        outcome: AuditOutcome,
    ) -> Self {
        Self {
            event_id: generate_event_id(),
            timestamp_utc: format_now_rfc3339_utc(),
            operation,
            target: target.into(),
            target_version: None,
            outcome,
            reason: None,
        }
    }

    pub fn with_event_id(mut self, event_id: impl Into<String>) -> Self {
        self.event_id = event_id.into();
        self
    }

    pub fn with_target_version(mut self, version: u64) -> Self {
        self.target_version = Some(version);
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// 绑定正式序号生成首次落盘的 [`AuditEvent`]。
    pub fn into_event(self, seq: u64) -> AuditEvent {
        AuditEvent {
            seq,
            event_id: Some(self.event_id),
            timestamp_utc: self.timestamp_utc,
            operation: self.operation,
            target: self.target,
            target_version: self.target_version,
            outcome: self.outcome,
            reason: self.reason,
            compensates_event_id: None,
        }
    }

    /// 克隆草稿并绑定正式序号生成 [`AuditEvent`]。
    pub fn to_event(&self, seq: u64) -> AuditEvent {
        self.clone().into_event(seq)
    }

    /// 为滞后或重试待补记录生成带 `compensates_event_id` 关联的新序号补偿事件。
    pub fn to_compensation_event(&self, seq: u64) -> AuditEvent {
        AuditEvent {
            seq,
            event_id: Some(generate_event_id()),
            timestamp_utc: format_now_rfc3339_utc(),
            operation: self.operation,
            target: self.target.clone(),
            target_version: self.target_version,
            outcome: self.outcome,
            reason: self.reason.clone(),
            compensates_event_id: Some(self.event_id.clone()),
        }
    }
}

/// 审计写入、序号分配或恢复校验错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditError {
    Io {
        message: String,
    },
    Serialization {
        message: String,
    },
    NonMonotonicSequence {
        last_seq: u64,
        attempted_seq: u64,
    },
    /// 审计序号已达到 `u64::MAX`，无法继续分配严格单调递增序号。
    SequenceExhausted {
        last_seq: u64,
    },
    /// 单条事件序列化后的字节数超过硬上限。
    EventTooLarge {
        size_bytes: usize,
        max_bytes: usize,
    },
    /// 进程内已有另一个活跃 [`JsonlFileAuditSink`] 独占同一规范化路径。
    DuplicateWriter {
        path: String,
    },
    /// 审计接收器因未修复损坏、回滚失败、外部篡改或不确定同步已进入隔离态，拒绝后续写入。
    Quarantined {
        reason: QuarantineReason,
        detail: String,
    },
    /// 数据已写入内核缓冲但 `sync_data` 失败，落盘状态不确定；sink 已自动置入隔离态。
    SyncUncertain {
        seq: u64,
        event_id: Option<String>,
        committed_offset: u64,
        message: String,
    },
    /// 单一写入者后台线程已关闭或异常退出。
    WriterClosed {
        message: String,
    },
    InjectedFailure {
        reason: String,
    },
    TaskJoin {
        message: String,
    },
}

impl AuditError {
    pub fn io(message: impl Into<String>) -> Self {
        Self::Io {
            message: message.into(),
        }
    }

    pub fn injected(reason: impl Into<String>) -> Self {
        Self::InjectedFailure {
            reason: reason.into(),
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { message } => write!(f, "audit I/O error: {message}"),
            Self::Serialization { message } => write!(f, "audit serialization error: {message}"),
            Self::NonMonotonicSequence {
                last_seq,
                attempted_seq,
            } => write!(
                f,
                "audit sequence must be strictly monotonic (last={last_seq}, attempted={attempted_seq})"
            ),
            Self::SequenceExhausted { last_seq } => {
                write!(f, "audit sequence space exhausted at seq={last_seq}")
            }
            Self::EventTooLarge {
                size_bytes,
                max_bytes,
            } => write!(
                f,
                "audit event serialized size ({size_bytes} bytes) exceeds limit ({max_bytes} bytes)"
            ),
            Self::DuplicateWriter { path } => write!(
                f,
                "audit log path is already owned by an active writer in this process: {path}"
            ),
            Self::Quarantined { reason, detail } => {
                write!(f, "audit sink is quarantined ({reason:?}): {detail}")
            }
            Self::SyncUncertain {
                seq,
                event_id,
                committed_offset,
                message,
            } => write!(
                f,
                "audit sync_data outcome uncertain for seq={seq} (event_id={event_id:?}, offset_before_write={committed_offset}): {message}"
            ),
            Self::WriterClosed { message } => {
                write!(f, "audit writer thread is closed: {message}")
            }
            Self::InjectedFailure { reason } => write!(f, "audit sink failed: {reason}"),
            Self::TaskJoin { message } => write!(f, "audit blocking task failed: {message}"),
        }
    }
}

impl std::error::Error for AuditError {}

/// 背压不可丢弃审计的 dyn-safe 异步返回类型。
pub type AuditFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AuditError>> + Send + 'a>>;

/// 不可丢弃、调用方必须 `await` 持久化确认的审计接收器窄 trait。
pub trait AuditSink: Send + Sync + 'static {
    fn append(&self, event: AuditEvent) -> AuditFuture<'_>;
}

#[derive(Default)]
struct InMemoryAuditState {
    events: Vec<AuditEvent>,
    fail_next: Option<String>,
    fail_always: Option<String>,
    write_delay: Option<Duration>,
}

/// 内存态审计接收器，内置故障注入与延迟背压模拟，用于单元测试与离线演练。
#[derive(Clone, Default)]
pub struct InMemoryAuditSink {
    state: Arc<Mutex<InMemoryAuditState>>,
}

impl fmt::Debug for InMemoryAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryAuditSink")
            .field("event_count", &self.len())
            .finish()
    }
}

impl InMemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .events
            .clone()
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .events
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn last_seq(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .events
            .last()
            .map_or(0, |e| e.seq)
    }

    /// 注入下一次 `append` 的瞬时失败（触发一次后自动清除）。
    pub fn inject_next_failure(&self, reason: impl Into<String>) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .fail_next = Some(reason.into());
    }

    /// 开启或关闭持续失败模式（模拟磁盘已满/只读故障）。
    pub fn set_always_fail(&self, reason: Option<String>) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .fail_always = reason;
    }

    /// 模拟异步写盘背压延迟。
    pub fn set_write_delay(&self, delay: Option<Duration>) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .write_delay = delay;
    }
}

impl AuditSink for InMemoryAuditSink {
    fn append(&self, event: AuditEvent) -> AuditFuture<'_> {
        Box::pin(async move {
            let delay = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .write_delay;
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }

            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(reason) = guard.fail_always.clone() {
                return Err(AuditError::injected(reason));
            }
            if let Some(reason) = guard.fail_next.take() {
                return Err(AuditError::injected(reason));
            }
            let last_seq = guard.events.last().map_or(0, |e| e.seq);
            if event.seq <= last_seq {
                return Err(AuditError::NonMonotonicSequence {
                    last_seq,
                    attempted_seq: event.seq,
                });
            }
            guard.events.push(event);
            Ok(())
        })
    }
}

/// 审计包裹吊销操作的结构化错误。
///
/// 当凭据吊销已成功落地但审计写入失败或序号耗尽时，返回
/// [`RevokeAuditError::AuditAppendFailedAfterRevoke`]：待补记录已同步保底留在
/// [`AuditSequencer`] 队列中，绝不回滚吊销，也不会因调用方取消而丢失待补事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevokeAuditError<E> {
    /// 吊销操作本身失败，凭据状态未变。
    RevokeFailed(E),
    /// 凭据吊销已安全生效且待补记录已同步入队，但当次审计持久化失败。
    AuditAppendFailedAfterRevoke {
        revoked: bool,
        pending_record: Box<PendingAuditRecord>,
        audit_error: AuditError,
    },
    /// 版本外共享墓碑账本已立即生效且审计记录已同步入队，但底层凭据存储撤销报错。
    ///
    /// 注意：此时凭据已在共享墓碑层面被强制阻断（401），状态已改变，绝不可误当作未生效重试。
    RevokedInLedgerButStoreFailed {
        pending_record: Box<PendingAuditRecord>,
        store_error: E,
        audit_error: Option<AuditError>,
    },
}

impl<E> RevokeAuditError<E> {
    /// 若凭据吊销或共享墓碑已生效并保留了待补审计记录，返回该记录的借用。
    pub fn pending_record(&self) -> Option<&PendingAuditRecord> {
        match self {
            Self::RevokeFailed(_) => None,
            Self::AuditAppendFailedAfterRevoke { pending_record, .. }
            | Self::RevokedInLedgerButStoreFailed { pending_record, .. } => Some(pending_record),
        }
    }
}

impl<E: fmt::Display> fmt::Display for RevokeAuditError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RevokeFailed(err) => write!(f, "credential revocation failed: {err}"),
            Self::AuditAppendFailedAfterRevoke {
                revoked,
                pending_record,
                audit_error,
            } => write!(
                f,
                "credential revocation succeeded (revoked={revoked}) for '{}' (event_id={}) but audit persistence failed ({audit_error}); pending record retained in sequencer",
                pending_record.draft.target, pending_record.draft.event_id
            ),
            Self::RevokedInLedgerButStoreFailed {
                pending_record,
                store_error,
                audit_error,
            } => write!(
                f,
                "credential tombstone enforced in shared ledger for '{}' (event_id={}) but backing store revocation failed ({store_error}); audit_error={audit_error:?}",
                pending_record.draft.target, pending_record.draft.event_id
            ),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for RevokeAuditError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RevokeFailed(err) => Some(err),
            Self::AuditAppendFailedAfterRevoke { audit_error, .. } => Some(audit_error),
            Self::RevokedInLedgerButStoreFailed { store_error, .. } => Some(store_error),
        }
    }
}

/// 安全优先、取消安全的通用审计吊销包装器（统一经由 [`AuditSequencer`] 分配序号与保底入队）。
///
/// 严格执行「先无锁使吊销生效 -> 立即同步入队待补记录 -> 串行冲刷落盘」：
/// 即使调用方在等待落盘期间取消 future、存储故障或序号耗尽，凭据吊销依然成立且待补事件绝不丢失。
pub async fn audited_revoke_with<F, Fut, E>(
    sequencer: &AuditSequencer,
    subject: impl Into<String>,
    reason: Option<String>,
    revoke_op: F,
) -> Result<(bool, u64), RevokeAuditError<E>>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<bool, E>>,
{
    sequencer.audited_revoke(subject, reason, revoke_op).await
}

/// 针对单机独立 [`crate::auth::api_key::ApiKeyRevoker`] 的安全优先审计吊销辅助函数。
///
/// 注意：在启用热发布或多快照场景下，若各快照可能替换独立存储，请使用
/// [`audited_revoke_api_key_with_ledger`] 或 [`crate::reload::SnapshotPublisher::revoke_api_key`]
/// 以同步写入共享 [`crate::auth::RevocationLedger`] 版本外墓碑，杜绝新快照或回切复活已吊销密钥。
#[cfg(feature = "auth")]
pub async fn audited_revoke_api_key(
    revoker: &dyn crate::auth::api_key::ApiKeyRevoker,
    sequencer: &AuditSequencer,
    key_id: &str,
    reason: Option<String>,
) -> Result<(bool, u64), RevokeAuditError<crate::auth::api_key::ApiKeyStoreError>> {
    audited_revoke_with(sequencer, format!("api_key:{key_id}"), reason, || {
        revoker.revoke_key(key_id)
    })
    .await
}

/// 统一共享墓碑 + 底层存储 + 取消安全审计的 API Key 吊销入口。
///
/// 写共享 `RevocationLedger` `key_id` 墓碑与待补审计入队在首个 `.await` 之前**原子同步完成**，
/// 确保即使调用方中途取消或底层存储报错，墓碑已生效且审计待补记录绝不丢失。
#[cfg(feature = "auth")]
pub async fn audited_revoke_api_key_with_ledger<R>(
    ledger: &crate::auth::RevocationLedger,
    scheme: &str,
    revoker: &R,
    sequencer: &AuditSequencer,
    key_id: &str,
    reason: Option<String>,
) -> Result<(bool, u64), RevokeAuditError<crate::auth::api_key::ApiKeyStoreError>>
where
    R: crate::auth::api_key::ApiKeyRevoker + ?Sized,
{
    // 1. 写版本外共享 key_id 墓碑与同步入队待补审计记录原子紧邻完成，零 await 取消窗口。
    let _gen = ledger.revoke_key_id(scheme, key_id);
    let mut draft = AuditEventDraft::new(
        AuditOperation::Revoke,
        format!("api_key:{key_id}"),
        AuditOutcome::Committed,
    );
    if let Some(r) = reason {
        draft = draft.with_reason(r);
    }
    let (event_id, receipt_rx) = sequencer.enqueue_pending_with_receipt(draft);

    // 2. 撤销底层存储；若存储报错，显式区分「墓碑已生效但存储失败」而非误报状态未变。
    match revoker.revoke_key(key_id).await {
        Ok(revoked) => {
            sequencer
                .flush_queued_revocation(&event_id, receipt_rx, revoked)
                .await
        }
        Err(store_error) => {
            let audit_error = sequencer.flush_pending().await.err();
            let pending_record =
                sequencer
                    .find_pending_record(&event_id)
                    .unwrap_or_else(|| PendingAuditRecord {
                        draft: AuditEventDraft::new(
                            AuditOperation::Revoke,
                            format!("api_key:{key_id}"),
                            AuditOutcome::Committed,
                        )
                        .with_event_id(event_id.clone()),
                        last_attempted_seq: None,
                        attempts: 0,
                        last_error: audit_error.as_ref().map(ToString::to_string),
                    });
            Err(RevokeAuditError::RevokedInLedgerButStoreFailed {
                pending_record: Box::new(pending_record),
                store_error,
                audit_error,
            })
        }
    }
}

pub(crate) fn generate_event_id() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let pid = std::process::id();
    let seq = EVENT_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("evt-{millis:013x}-{pid:x}-{seq:06x}")
}

/// 零外部依赖的 UTC RFC 3339 毫秒级时间戳格式化（基于 Howard Hinnant 公历日期换算算法）。
pub(crate) fn format_now_rfc3339_utc() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_unix_millis_rfc3339_utc(dur.as_secs(), dur.subsec_millis())
}

fn format_unix_millis_rfc3339_utc(secs: u64, millis: u32) -> String {
    let days = (secs / 86_400) as i64;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant `civil_from_days`（原点 1970-01-01）
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}
