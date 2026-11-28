use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use crate::audit::file_sink::{
    AuditRecoveryReport, CorruptedLineInfo, DEFAULT_MAX_CORRUPTED_RECORDS,
    DEFAULT_MAX_RECOVERY_LINE_BYTES,
};
use crate::audit::{AuditError, AuditEvent};

// IETF draft-eastlake-fnv 64-bit FNV-1a 标准参数，用于零依赖流式损坏指纹计算。
const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// 按需流式读取 JSONL 审计日志时单行的解析条目。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditLogEntry {
    Valid(AuditEvent),
    Corrupted(CorruptedLineInfo),
}

/// 内存严格有界的 JSONL 审计日志只读流式读取器。
pub struct AuditEventReader {
    reader: BufReader<File>,
    max_line_bytes: usize,
    raw_buf: Vec<u8>,
    current_offset: u64,
    line_number: usize,
    last_valid_seq: Option<u64>,
}

impl AuditEventReader {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with_max_line_bytes(path, DEFAULT_MAX_RECOVERY_LINE_BYTES)
    }

    pub fn open_with_max_line_bytes(
        path: impl AsRef<Path>,
        max_line_bytes: usize,
    ) -> Result<Self, AuditError> {
        let file = File::open(path.as_ref())
            .map_err(|e| AuditError::io(format!("open audit file failed: {e}")))?;
        Ok(Self {
            reader: BufReader::new(file),
            max_line_bytes: max_line_bytes.max(1),
            raw_buf: Vec::new(),
            current_offset: 0,
            line_number: 0,
            last_valid_seq: None,
        })
    }

    /// 读取并解析下一条日志记录（遇到损坏行返回 `AuditLogEntry::Corrupted` 而不中止流）。
    pub fn next_entry(&mut self) -> Result<Option<AuditLogEntry>, AuditError> {
        let Some(line) =
            read_bounded_line(&mut self.reader, self.max_line_bytes, &mut self.raw_buf)?
        else {
            return Ok(None);
        };
        self.line_number += 1;
        let line_offset = self.current_offset;
        self.current_offset += line.byte_len;

        let parsed = if line.exceeded_limit {
            Err(format!(
                "audit line length ({} bytes) exceeded recovery limit ({} bytes)",
                line.byte_len, self.max_line_bytes
            ))
        } else {
            parse_audit_line(&self.raw_buf, line.has_newline, self.last_valid_seq)
        };

        match parsed {
            Ok(event) => {
                self.last_valid_seq = Some(event.seq);
                Ok(Some(AuditLogEntry::Valid(event)))
            }
            Err(reason) => Ok(Some(AuditLogEntry::Corrupted(CorruptedLineInfo {
                line_number: self.line_number,
                byte_offset: line_offset,
                byte_len: line.byte_len,
                reason,
                digest_fnv1a64: format!("fnv1a64:{:016x}", line.fnv1a64),
            }))),
        }
    }
}

pub(super) struct BoundedLineMeta {
    pub(super) byte_len: u64,
    pub(super) has_newline: bool,
    pub(super) exceeded_limit: bool,
    pub(super) fnv1a64: u64,
}

/// 离线按路径执行有界内存恢复扫描。
pub(super) fn scan_path_sync(
    path: &Path,
    max_line_bytes: usize,
) -> Result<AuditRecoveryReport, AuditError> {
    let mut file =
        File::open(path).map_err(|e| AuditError::io(format!("open audit file failed: {e}")))?;
    scan_file_handle(&mut file, max_line_bytes)
}

/// 对已打开的唯一文件句柄从偏移 0 执行有界内存恢复扫描，避免路径重开导致的文件身份漂移。
pub(super) fn scan_file_handle(
    file: &mut File,
    max_line_bytes: usize,
) -> Result<AuditRecoveryReport, AuditError> {
    let max_line_bytes = max_line_bytes.max(1);
    let total_file_bytes = file
        .metadata()
        .map_err(|e| AuditError::io(format!("stat audit file failed: {e}")))?
        .len();
    file.seek(SeekFrom::Start(0))
        .map_err(|e| AuditError::io(format!("seek audit file to start failed: {e}")))?;

    let mut reader = BufReader::new(&mut *file);
    let mut raw_buf = Vec::new();
    let mut valid_event_count: u64 = 0;
    let mut first_valid_seq: Option<u64> = None;
    let mut last_valid_seq: Option<u64> = None;
    let mut valid_prefix_bytes: u64 = 0;
    let mut corrupted_tail: Option<CorruptedLineInfo> = None;
    let mut corrupted_middle_lines = Vec::new();
    let mut omitted_corrupted_middle_count: usize = 0;
    let mut current_offset: u64 = 0;
    let mut line_number: usize = 0;

    while let Some(line) = read_bounded_line(&mut reader, max_line_bytes, &mut raw_buf)? {
        line_number += 1;
        let line_offset = current_offset;
        current_offset += line.byte_len;
        let is_last_line = current_offset >= total_file_bytes;

        let parsed = if line.exceeded_limit {
            Err(format!(
                "audit line length ({} bytes) exceeded recovery limit ({} bytes)",
                line.byte_len, max_line_bytes
            ))
        } else {
            parse_audit_line(&raw_buf, line.has_newline, last_valid_seq)
        };

        match parsed {
            Ok(event) => {
                valid_event_count += 1;
                if first_valid_seq.is_none() {
                    first_valid_seq = Some(event.seq);
                }
                last_valid_seq = Some(event.seq);
                if corrupted_middle_lines.is_empty()
                    && omitted_corrupted_middle_count == 0
                    && corrupted_tail.is_none()
                {
                    valid_prefix_bytes = current_offset;
                }
            }
            Err(reason) => {
                let info = CorruptedLineInfo {
                    line_number,
                    byte_offset: line_offset,
                    byte_len: line.byte_len,
                    reason,
                    digest_fnv1a64: format!("fnv1a64:{:016x}", line.fnv1a64),
                };
                if is_last_line {
                    corrupted_tail = Some(info);
                } else if corrupted_middle_lines.len() < DEFAULT_MAX_CORRUPTED_RECORDS {
                    corrupted_middle_lines.push(info);
                } else {
                    omitted_corrupted_middle_count += 1;
                }
            }
        }
    }

    let committed_offset = match &corrupted_tail {
        Some(tail) => tail.byte_offset,
        None => total_file_bytes,
    };

    Ok(AuditRecoveryReport {
        valid_event_count,
        first_valid_seq,
        last_valid_seq,
        valid_prefix_bytes,
        committed_offset,
        total_file_bytes,
        corrupted_tail,
        corrupted_middle_lines,
        omitted_corrupted_middle_count,
    })
}

/// 严格按字节上限读取单行：超限后不再扩容 `buf`，但仍继续向前消耗至 `\n` 或 EOF
/// 以准确统计整行字节长度、滚动摘要以及下一行的真实偏移。
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    buf: &mut Vec<u8>,
) -> Result<Option<BoundedLineMeta>, AuditError> {
    buf.clear();
    let mut byte_len: u64 = 0;
    let mut has_newline = false;
    let mut exceeded_limit = false;
    let mut hash = FNV1A_64_OFFSET_BASIS;

    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| AuditError::io(format!("read audit file failed: {e}")))?;
        if available.is_empty() {
            break;
        }

        let (take_len, found_nl) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        let chunk = &available[..take_len];

        for &b in chunk {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV1A_64_PRIME);
        }

        byte_len = byte_len.saturating_add(take_len as u64);
        if !exceeded_limit {
            if buf.len().saturating_add(take_len) <= max_bytes {
                buf.extend_from_slice(chunk);
            } else {
                exceeded_limit = true;
                buf.clear();
            }
        }

        reader.consume(take_len);
        if found_nl {
            has_newline = true;
            break;
        }
    }

    if byte_len == 0 {
        return Ok(None);
    }

    Ok(Some(BoundedLineMeta {
        byte_len,
        has_newline,
        exceeded_limit,
        fnv1a64: hash,
    }))
}

/// 解析并校验单条审计 JSONL 行；所有错误信息仅含脱敏分类与位置，绝不拼接原文内容。
fn parse_audit_line(
    raw: &[u8],
    has_newline: bool,
    last_valid_seq: Option<u64>,
) -> Result<AuditEvent, String> {
    if !has_newline {
        return Err("missing terminating newline (truncated tail write)".to_owned());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|e| format!("invalid UTF-8 bytes at byte offset {}", e.valid_up_to()))?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err("empty audit line".to_owned());
    }
    let event: AuditEvent = serde_json::from_str(trimmed).map_err(|e| {
        format!(
            "invalid JSON payload ({:?} at line {} col {})",
            e.classify(),
            e.line(),
            e.column()
        )
    })?;
    if event.seq == 0 {
        return Err("invalid audit seq (must be >= 1)".to_owned());
    }
    if let Some(prev) = last_valid_seq {
        if event.seq <= prev {
            return Err(format!(
                "non-monotonic audit seq (prev={prev}, found={})",
                event.seq
            ));
        }
    }
    Ok(event)
}
