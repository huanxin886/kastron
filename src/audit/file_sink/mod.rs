mod lock;
mod scanner;
mod writer;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::sync::oneshot;

use crate::audit::{AuditError, AuditEvent, AuditFuture, AuditSink};

pub use scanner::{AuditEventReader, AuditLogEntry};
#[cfg(test)]
pub(crate) use writer::TestWriterFault;
use writer::{JsonlWriterHandle, WriterCommand, WriterSharedSnapshot, open_writer_sync};

/// 写入端单条 JSONL 审计事件的默认最大字节数（64 KiB，含末尾 `\n`）。
pub const DEFAULT_MAX_EVENT_BYTES: usize = 64 * 1024;

/// 启动恢复与流式扫描单行的默认硬字节上限（128 KiB），防止超长残行导致 OOM。
pub const DEFAULT_MAX_RECOVERY_LINE_BYTES: usize = 128 * 1024;

/// 恢复报告中保留的中间损坏行元数据条目上限，防止全损坏大文件撑爆内存。
pub const DEFAULT_MAX_CORRUPTED_RECORDS: usize = 1024;

/// 审计日志文件恢复扫描中发现的单条损坏行脱敏元信息。
///
/// 严禁携带原始明文预览，仅保留行号、偏移、长度、结构化分类与 FNV-1a 64-bit 指纹摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorruptedLineInfo {
    /// 1-based 行号。
    pub line_number: usize,
    /// 该行起始字节偏移。
    pub byte_offset: u64,
    /// 该行原始字节长度（包含末尾换行符，若有）。
    pub byte_len: u64,
    /// 脱敏后的结构化损坏原因分类（绝不回显原始行内容）。
    pub reason: String,
    /// 该行原始字节的 64-bit FNV-1a 十六进制摘要（格式 `fnv1a64:<16 hex>`）。
    pub digest_fnv1a64: String,
}

/// JSONL 审计日志文件启动恢复与完整性校验报告（内存严格有界，不缓存全量事件）。
///
/// 如需按需读取单条有效事件，请使用 [`AuditEventReader::open`] 或
/// [`JsonlFileAuditSink::read_events_from_path`]。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecoveryReport {
    /// 校验通过的合法事件总数。
    pub valid_event_count: u64,
    /// 首个合法事件序号（若存在）。
    pub first_valid_seq: Option<u64>,
    /// 最后一个合法事件序号（若存在）。
    pub last_valid_seq: Option<u64>,
    /// 文件起始连续无损坏前缀的字节数。
    pub valid_prefix_bytes: u64,
    /// 已验证的有效文件偏移（洁净文件等于 `total_file_bytes`，仅尾损坏时等于损坏尾行起始偏移）。
    pub committed_offset: u64,
    /// 扫描时文件总字节数。
    pub total_file_bytes: u64,
    /// 文件末尾损坏行元信息（若有）。
    pub corrupted_tail: Option<CorruptedLineInfo>,
    /// 中间损坏行元信息列表（最多保留 `DEFAULT_MAX_CORRUPTED_RECORDS` 条）。
    pub corrupted_middle_lines: Vec<CorruptedLineInfo>,
    /// 超出报告保留上限而被省略明细的中间损坏行计数。
    pub omitted_corrupted_middle_count: usize,
}

impl AuditRecoveryReport {
    pub fn is_clean(&self) -> bool {
        self.corrupted_tail.is_none()
            && self.corrupted_middle_lines.is_empty()
            && self.omitted_corrupted_middle_count == 0
    }

    pub fn has_corrupted_tail(&self) -> bool {
        self.corrupted_tail.is_some()
    }

    pub fn has_corrupted_middle(&self) -> bool {
        !self.corrupted_middle_lines.is_empty() || self.omitted_corrupted_middle_count > 0
    }

    pub fn total_corrupted_middle_count(&self) -> usize {
        self.corrupted_middle_lines.len() + self.omitted_corrupted_middle_count
    }
}

/// 审计接收器进入隔离态的具体根因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineReason {
    CorruptedTail,
    CorruptedMiddleLines,
    CorruptedMiddleAndTail,
    WriteRollbackFailed,
    SyncUncertain,
    ExternalModification,
}

/// `write_all` 成功但 `sync_data` 失败后保留的可核对不确定提交上下文。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncertainCommit {
    pub seq: u64,
    pub event_id: Option<String>,
    pub offset_before_write: u64,
    pub bytes_written: usize,
    pub error: String,
}

/// 隔离态详细快照，供监控、告警与显式恢复/核对使用。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineState {
    pub reason: QuarantineReason,
    pub committed_offset: u64,
    pub last_confirmed_seq: u64,
    pub detail: String,
    pub uncertain_commit: Option<UncertainCommit>,
}

/// 取消安全的单一写者 JSONL 审计接收器。
///
/// 文件句柄、已验证安全偏移 `committed_offset`、`last_seq` 与隔离状态全部独占在唯一后台串行
/// 写入线程中；进程内按规范化路径强制唯一写者，调用方取消 async future 仅丢弃回执而不中断
/// 后台原子落盘事务。
#[derive(Clone)]
pub struct JsonlFileAuditSink {
    path: Arc<PathBuf>,
    canonical_path: Arc<PathBuf>,
    handle: Arc<JsonlWriterHandle>,
    shared: Arc<WriterSharedSnapshot>,
}

impl fmt::Debug for JsonlFileAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonlFileAuditSink")
            .field("path", &self.path)
            .field("last_seq", &self.last_seq())
            .field("committed_offset", &self.committed_offset())
            .field("quarantined", &self.is_quarantined())
            .finish()
    }
}

impl JsonlFileAuditSink {
    /// 以默认字节上限打开或创建 JSONL 审计日志文件，并在单一写者内完成启动恢复扫描。
    ///
    /// 若扫描发现任何损坏（尾行或中段），sink 会立即进入隔离态禁止盲目追加，必须由调用方显式
    /// 调用 [`Self::truncate_corrupted_tail`]（仅对安全尾损坏可解除隔离）或离线轮换后恢复。
    pub async fn open_and_recover(
        path: impl AsRef<Path>,
    ) -> Result<(Self, AuditRecoveryReport), AuditError> {
        Self::open_and_recover_with_limits(
            path,
            DEFAULT_MAX_EVENT_BYTES,
            DEFAULT_MAX_RECOVERY_LINE_BYTES,
        )
        .await
    }

    /// 以自定义单条事件体积上限与恢复扫描单行上限打开并恢复 JSONL 审计日志文件。
    pub async fn open_and_recover_with_limits(
        path: impl AsRef<Path>,
        max_event_bytes: usize,
        max_recovery_line_bytes: usize,
    ) -> Result<(Self, AuditRecoveryReport), AuditError> {
        let path_buf = path.as_ref().to_path_buf();
        let opened = tokio::task::spawn_blocking(move || {
            open_writer_sync(path_buf, max_event_bytes, max_recovery_line_bytes)
        })
        .await
        .map_err(|e| AuditError::TaskJoin {
            message: e.to_string(),
        })??;

        let sink = Self {
            path: Arc::new(opened.path),
            canonical_path: Arc::new(opened.canonical_path),
            handle: Arc::new(opened.handle),
            shared: opened.shared,
        };
        Ok((sink, opened.report))
    }

    /// 在单一写者线程内使用同一文件句柄执行串行只读完整性校验。
    pub async fn recover_and_verify(&self) -> Result<AuditRecoveryReport, AuditError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.handle
            .send(WriterCommand::RecoverAndVerify { reply: reply_tx })?;
        reply_rx.await.map_err(|_| AuditError::WriterClosed {
            message: "audit writer dropped recover_and_verify response".to_owned(),
        })?
    }

    /// 对指定路径执行离线有界内存恢复与完整性校验（运行于 `spawn_blocking`）。
    pub async fn recover_and_verify_path(
        path: impl AsRef<Path>,
    ) -> Result<AuditRecoveryReport, AuditError> {
        let path_buf = path.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || {
            scanner::scan_path_sync(&path_buf, DEFAULT_MAX_RECOVERY_LINE_BYTES)
        })
        .await
        .map_err(|e| AuditError::TaskJoin {
            message: e.to_string(),
        })?
    }

    /// 按需从离线路径流式读取最多 `max_events` 条合法审计事件（运行于 `spawn_blocking`）。
    pub async fn read_events_from_path(
        path: impl AsRef<Path>,
        max_events: usize,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        let path_buf = path.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || {
            let mut reader = AuditEventReader::open_with_max_line_bytes(
                &path_buf,
                DEFAULT_MAX_RECOVERY_LINE_BYTES,
            )?;
            let mut events = Vec::new();
            while events.len() < max_events {
                match reader.next_entry()? {
                    Some(AuditLogEntry::Valid(ev)) => events.push(ev),
                    Some(AuditLogEntry::Corrupted(_)) => {}
                    None => break,
                }
            }
            Ok(events)
        })
        .await
        .map_err(|e| AuditError::TaskJoin {
            message: e.to_string(),
        })?
    }

    /// 在单一写者线程内安全截断崩溃遗留的损坏尾行并落盘同步，返回截断后的最新恢复报告。
    ///
    /// 严格在写线程内实时重新扫描并按尾行 `byte_offset` 截断，取消回执也不会造成过时截断；
    /// 若截断后文件完全洁净则自动解除隔离态，若仍存在历史中间损坏行则继续保持隔离态禁止盲目追加。
    pub async fn truncate_corrupted_tail(&self) -> Result<AuditRecoveryReport, AuditError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.handle
            .send(WriterCommand::TruncateCorruptedTail { reply: reply_tx })?;
        reply_rx.await.map_err(|_| AuditError::WriterClosed {
            message: "audit writer dropped truncate_corrupted_tail response".to_owned(),
        })?
    }

    /// 隔离态（尤其是 `SyncUncertain` 或外部修复后）显式重新核对文件并尝试解除隔离。
    ///
    /// 在单一写者线程内重新扫描当前句柄并执行 `sync_data()`：
    /// 仅当文件完全洁净且同步成功时解除隔离态并同步最新 `committed_offset` 与 `last_seq`；
    /// 若仍检测到损坏，则维持隔离态并返回完整报告供上层处置。
    pub async fn reconcile(&self) -> Result<AuditRecoveryReport, AuditError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.handle
            .send(WriterCommand::Reconcile { reply: reply_tx })?;
        reply_rx.await.map_err(|_| AuditError::WriterClosed {
            message: "audit writer dropped reconcile response".to_owned(),
        })?
    }

    pub fn is_quarantined(&self) -> bool {
        self.shared.quarantined.load(Ordering::Acquire)
    }

    pub fn quarantine_state(&self) -> Option<QuarantineState> {
        self.shared
            .quarantine_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn has_unresolved_corrupted_tail(&self) -> bool {
        self.shared.corrupted_tail_pending.load(Ordering::Acquire)
    }

    pub fn path(&self) -> &Path {
        self.path.as_ref()
    }

    pub fn canonical_path(&self) -> &Path {
        self.canonical_path.as_ref()
    }

    pub fn last_seq(&self) -> u64 {
        self.shared.last_seq.load(Ordering::Acquire)
    }

    pub fn committed_offset(&self) -> u64 {
        self.shared.committed_offset.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) async fn inject_fault_for_test(
        &self,
        fault: TestWriterFault,
    ) -> Result<(), AuditError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.handle.send(WriterCommand::SetTestFault {
            fault,
            reply: reply_tx,
        })?;
        reply_rx.await.map_err(|_| AuditError::WriterClosed {
            message: "audit writer dropped test fault ack".to_owned(),
        })
    }
}

impl AuditSink for JsonlFileAuditSink {
    fn append(&self, event: AuditEvent) -> AuditFuture<'_> {
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            // 同步投递至唯一写者队列后，即使调用方立即 drop 该 future，写线程仍原子完成该笔事务。
            self.handle.send(WriterCommand::Append {
                event,
                reply: reply_tx,
            })?;
            reply_rx.await.map_err(|_| AuditError::WriterClosed {
                message: "audit writer dropped append response".to_owned(),
            })?
        })
    }
}
