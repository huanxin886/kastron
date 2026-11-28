use std::io::IoSlice;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use crate::http::body::response::ResponseLease;

/// 响应头单行检查缓存上限：只需解析状态行、`Content-Length` 与 `Transfer-Encoding`，超长头（如大 Cookie）直接跳过尾部字节保持 O(1) 内存。
const MAX_RESP_HEAD_LINE_CAPTURE: usize = 256;

/// 内部租约转移能力：允许 Edge 在响应提交给 Hyper 前将活跃 `SnapshotLease` 原子移交至连接层 I/O。
///
/// 对 `()` 等静态零成本租约默认返回 `None`，不引入任何堆分配与额外运行时开销。
pub(crate) trait WireTransferableLease: ResponseLease + Sized + Send + 'static {
    fn take_for_wire(&mut self) -> Option<Box<dyn ResponseLease + Send>> {
        None
    }
}

impl WireTransferableLease for () {}

#[cfg(feature = "reload")]
impl WireTransferableLease for crate::reload::SnapshotLease {
    fn take_for_wire(&mut self) -> Option<Box<dyn ResponseLease + Send>> {
        self.take_active()
            .map(|active| Box::new(active) as Box<dyn ResponseLease + Send>)
    }
}

/// 逐字节/整片跳过 O(1) 内存的 HTTP/1.1 响应 wire 帧边界状态机。
///
/// 权威判定 Hyper 写出的真实响应头（区分 `Transfer-Encoding: chunked`、`Content-Length`、
/// `HEAD`/`204`/`304`/`101` 无体响应及 `1xx` 临时响应），确保 chunked 响应绝不会把前一个数据块的
/// `poll_flush` 误判为 `0\r\n\r\n` 终结块已写出而提前释放快照租约。
enum ResponseWireState {
    ReadingHead {
        line_buf: Vec<u8>,
        line_truncated: bool,
        is_first_line: bool,
        status_code: Option<u16>,
        is_chunked: bool,
        content_length: Option<u64>,
    },
    FixedBody {
        remaining: u64,
    },
    ChunkSizeLine {
        size: u64,
        in_ext: bool,
    },
    ChunkDataAndCrlf {
        remaining: u64,
    },
    ChunkTrailers {
        line_empty: bool,
    },
    UntilEof,
    Complete,
}

struct ResponseWireParser {
    is_head_request: bool,
    state: ResponseWireState,
}

impl ResponseWireParser {
    fn new(is_head_request: bool) -> Self {
        Self {
            is_head_request,
            state: ResponseWireState::ReadingHead {
                line_buf: Vec::with_capacity(64),
                line_truncated: false,
                is_first_line: true,
                status_code: None,
                is_chunked: false,
                content_length: None,
            },
        }
    }

    fn is_complete(&self) -> bool {
        matches!(self.state, ResponseWireState::Complete)
    }

    fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match &mut self.state {
                ResponseWireState::Complete | ResponseWireState::UntilEof => return,
                ResponseWireState::FixedBody { remaining } => {
                    let consume = (bytes.len() as u64).min(*remaining);
                    *remaining -= consume;
                    bytes = &bytes[consume as usize..];
                    if *remaining == 0 {
                        self.state = ResponseWireState::Complete;
                        return;
                    }
                }
                ResponseWireState::ChunkDataAndCrlf { remaining } => {
                    let consume = (bytes.len() as u64).min(*remaining);
                    *remaining -= consume;
                    bytes = &bytes[consume as usize..];
                    if *remaining == 0 {
                        self.state = ResponseWireState::ChunkSizeLine {
                            size: 0,
                            in_ext: false,
                        };
                    }
                }
                ResponseWireState::ChunkSizeLine { size, in_ext } => {
                    let b = bytes[0];
                    bytes = &bytes[1..];
                    if b == b'\n' {
                        let chunk_len = *size;
                        if chunk_len == 0 {
                            self.state = ResponseWireState::ChunkTrailers { line_empty: true };
                        } else {
                            self.state = ResponseWireState::ChunkDataAndCrlf {
                                remaining: chunk_len.saturating_add(2),
                            };
                        }
                    } else if b == b'\r' {
                        // 等待紧随的 `\n`
                    } else if !*in_ext {
                        if b == b';' {
                            *in_ext = true;
                        } else if let Some(d) = hex_digit(b) {
                            *size = size.saturating_mul(16).saturating_add(u64::from(d));
                        }
                    }
                }
                ResponseWireState::ChunkTrailers { line_empty } => {
                    let b = bytes[0];
                    bytes = &bytes[1..];
                    if b == b'\n' {
                        if *line_empty {
                            self.state = ResponseWireState::Complete;
                            return;
                        }
                        *line_empty = true;
                    } else if b != b'\r' {
                        *line_empty = false;
                    }
                }
                ResponseWireState::ReadingHead {
                    line_buf,
                    line_truncated,
                    is_first_line,
                    status_code,
                    is_chunked,
                    content_length,
                } => {
                    let b = bytes[0];
                    bytes = &bytes[1..];
                    if b != b'\n' {
                        if line_buf.len() < MAX_RESP_HEAD_LINE_CAPTURE {
                            line_buf.push(b);
                        } else {
                            *line_truncated = true;
                        }
                        continue;
                    }

                    if line_buf.last() == Some(&b'\r') {
                        line_buf.pop();
                    }

                    if *is_first_line {
                        *status_code = parse_http1_status_code(line_buf);
                        *is_first_line = false;
                        line_buf.clear();
                        *line_truncated = false;
                        continue;
                    }

                    if line_buf.is_empty() && !*line_truncated {
                        let code = *status_code;
                        // 1xx 临时响应（除 101 外）之后还有最终响应头，必须继续解析。
                        if matches!(code, Some(100..=199)) && code != Some(101) {
                            *is_first_line = true;
                            *status_code = None;
                            *is_chunked = false;
                            *content_length = None;
                            continue;
                        }
                        if self.is_head_request || matches!(code, Some(101 | 204 | 304)) {
                            self.state = ResponseWireState::Complete;
                        } else if *is_chunked {
                            self.state = ResponseWireState::ChunkSizeLine {
                                size: 0,
                                in_ext: false,
                            };
                        } else if let Some(len) = *content_length {
                            self.state = if len == 0 {
                                ResponseWireState::Complete
                            } else {
                                ResponseWireState::FixedBody { remaining: len }
                            };
                        } else {
                            self.state = ResponseWireState::UntilEof;
                        }
                        continue;
                    }

                    if !*line_truncated {
                        if let Some(colon) = line_buf.iter().position(|&c| c == b':') {
                            let name = &line_buf[..colon];
                            let value = &line_buf[colon + 1..];
                            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                                if contains_ascii_case_insensitive(value, b"chunked") {
                                    *is_chunked = true;
                                }
                            } else if name.eq_ignore_ascii_case(b"content-length") {
                                if let Ok(s) = std::str::from_utf8(value) {
                                    if let Ok(n) = s.trim().parse::<u64>() {
                                        *content_length = Some(n);
                                    }
                                }
                            }
                        }
                    }

                    line_buf.clear();
                    *line_truncated = false;
                }
            }
        }
    }
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_http1_status_code(line: &[u8]) -> Option<u16> {
    let sp = line.iter().position(|&b| b == b' ')?;
    let rest = &line[sp + 1..];
    if rest.len() < 3 {
        return None;
    }
    let digits = std::str::from_utf8(&rest[..3]).ok()?;
    digits.parse::<u16>().ok()
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|win| win.eq_ignore_ascii_case(needle))
}

struct ActiveRequestWireLease {
    req_seq: u64,
    lease: Box<dyn ResponseLease + Send>,
    abort_on_drain_cancel: bool,
    body_finished: bool,
    wrote_any_bytes: bool,
    flushed_after_last_write: bool,
    write_failed: bool,
    wire_parser: ResponseWireParser,
}

#[derive(Default)]
struct WireLeaseSlots {
    active_request: Option<ActiveRequestWireLease>,
    upgrade_lease: Option<Box<dyn ResponseLease + Send>>,
}

/// 基于单调请求序号的连接级在途响应与租约协调器。
///
/// 同时承担两项关键并发职责：
/// 1. 阻止 HTTP/1.1 流水线提前读取下一请求头，直至当前响应体与写缓冲确认写出完成；
/// 2. 托管当前响应与 `101 Upgrade` 连接的活跃快照租约，将快照强制取消信号接入底层写路径与升级 I/O。
#[derive(Default)]
pub(crate) struct ConnInFlightSignal {
    next_seq: AtomicU64,
    emitted_seq: AtomicU64,
    completed_seq: AtomicU64,
    upgraded: AtomicBool,
    waker: Mutex<Option<Waker>>,
    wire_leases: Mutex<WireLeaseSlots>,
}

impl ConnInFlightSignal {
    pub(crate) fn alloc_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub(crate) fn mark_emitted(&self, req_seq: u64) {
        self.emitted_seq.fetch_max(req_seq, Ordering::AcqRel);
    }

    pub(crate) fn complete_seq(&self, req_seq: u64) {
        let prev = self.completed_seq.fetch_max(req_seq, Ordering::AcqRel);
        if req_seq > prev {
            self.wake();
        }
    }

    pub(crate) fn mark_upgraded(&self) {
        if !self.upgraded.swap(true, Ordering::AcqRel) {
            self.wake();
        }
    }

    pub(crate) fn is_upgraded(&self) -> bool {
        self.upgraded.load(Ordering::Acquire)
    }

    pub(crate) fn should_hold_next_head(&self) -> bool {
        !self.is_upgraded()
            && self.emitted_seq.load(Ordering::Acquire) > self.completed_seq.load(Ordering::Acquire)
    }

    pub(crate) fn register_waker(&self, waker: &Waker) {
        // 取出旧 `Waker` 并在锁外 drop，防止自定义 `Waker::drop` 重入锁导致死锁。
        let replaced = match self.waker.lock() {
            Ok(mut slot) => {
                let needs_update = slot.as_ref().is_none_or(|w| !w.will_wake(waker));
                if needs_update {
                    slot.replace(waker.clone())
                } else {
                    None
                }
            }
            Err(poisoned) => {
                let mut slot = poisoned.into_inner();
                slot.replace(waker.clone())
            }
        };
        drop(replaced);
    }

    fn wake(&self) {
        let waker = match self.waker.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// 在提交 `101 Switching Protocols` / `CONNECT 2xx` 响应给 Hyper 前原子接管活跃租约，
    /// 持续持有至升级后的底层 `Http1WireInspector` 释放或被快照强制取消中断。
    pub(crate) fn attach_upgrade_lease(&self, lease: Box<dyn ResponseLease + Send>) {
        let prev = {
            let mut slots = self
                .wire_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slots.upgrade_lease.replace(lease)
        };
        drop(prev);
    }

    /// 将普通 HTTP 响应的活跃租约挂入连接写路径，使空响应与末帧在真实 `poll_flush` 写出完整帧后才释放，
    /// 并在写缓冲背压期间直接感知快照强制取消。
    pub(crate) fn attach_request_lease(
        &self,
        req_seq: u64,
        lease: Box<dyn ResponseLease + Send>,
        abort_on_drain_cancel: bool,
        is_head_request: bool,
    ) {
        let prev = {
            let mut slots = self
                .wire_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slots.active_request.replace(ActiveRequestWireLease {
                req_seq,
                lease,
                abort_on_drain_cancel,
                body_finished: false,
                wrote_any_bytes: false,
                flushed_after_last_write: false,
                write_failed: false,
                wire_parser: ResponseWireParser::new(is_head_request),
            })
        };
        drop(prev);
    }

    /// 通知连接层：指定请求的响应体帧已全部移交 Hyper `WriteBuf` 且 `KastronResponseBody` 已完成内部析构。
    ///
    /// 仅在底层写路径已明确失败，或响应 wire 帧（含 chunked 终结块 `0\r\n\r\n`）已完整写出并经 `poll_flush`
    /// 刷盘后才立即释放租约；绝不把 chunked 中间数据块的旧 `flush` 误判为响应结束。
    pub(crate) fn mark_body_finished(&self, req_seq: u64) -> bool {
        let (matched, ready_to_release) = {
            let mut slots = self
                .wire_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(active) = slots.active_request.as_mut() {
                if active.req_seq == req_seq {
                    active.body_finished = true;
                    let can_release = active.write_failed
                        || (active.wrote_any_bytes
                            && active.flushed_after_last_write
                            && active.wire_parser.is_complete());
                    if can_release {
                        (true, slots.active_request.take())
                    } else {
                        (true, None)
                    }
                } else {
                    (false, None)
                }
            } else {
                (false, None)
            }
        };
        if let Some(mut active) = ready_to_release {
            active.lease.release();
            drop(active);
            self.complete_seq(req_seq);
        }
        matched
    }

    /// 响应体发生异常中止（如流错误、超时、panic 或 `DrainCancelled`）且内部流已析构后立即释放并推进序号。
    pub(crate) fn abort_request_lease(&self, req_seq: u64) {
        let taken = {
            let mut slots = self
                .wire_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slots
                .active_request
                .as_ref()
                .is_some_and(|a| a.req_seq == req_seq)
            {
                slots.active_request.take()
            } else {
                None
            }
        };
        if let Some(mut active) = taken {
            active.lease.release();
            drop(active);
            self.complete_seq(req_seq);
        }
    }

    /// 将实际写入底层 I/O 的字节切片推进响应 wire 帧状态机。
    pub(crate) fn on_wire_write_bytes(&self, written: &[u8]) {
        if written.is_empty() {
            return;
        }
        let mut slots = self
            .wire_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = slots.active_request.as_mut() {
            active.wrote_any_bytes = true;
            active.flushed_after_last_write = false;
            active.wire_parser.feed(written);
        }
    }

    /// 将 `poll_write_vectored` 实际写出的前 `written_bytes` 字节按片推进响应 wire 帧状态机。
    pub(crate) fn on_wire_write_vectored_bytes(&self, bufs: &[IoSlice<'_>], written_bytes: usize) {
        if written_bytes == 0 {
            return;
        }
        let mut slots = self
            .wire_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = slots.active_request.as_mut() {
            active.wrote_any_bytes = true;
            active.flushed_after_last_write = false;
            let mut remaining = written_bytes;
            for slice in bufs {
                if remaining == 0 {
                    break;
                }
                let take = remaining.min(slice.len());
                if take > 0 {
                    active.wire_parser.feed(&slice[..take]);
                    remaining -= take;
                }
            }
        }
    }

    /// 底层套接字 `poll_flush` 返回 `Ready(Ok(()))` 时标记已刷盘；仅在响应体已结束且完整 wire 帧写出后才在锁外释放租约。
    pub(crate) fn on_wire_flush_complete(&self) {
        let taken = {
            let mut slots = self
                .wire_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(active) = slots.active_request.as_mut() {
                if active.wrote_any_bytes {
                    active.flushed_after_last_write = true;
                }
                if active.body_finished
                    && active.wrote_any_bytes
                    && active.wire_parser.is_complete()
                {
                    slots.active_request.take()
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(mut active) = taken {
            let seq = active.req_seq;
            active.lease.release();
            drop(active);
            self.complete_seq(seq);
        }
    }

    /// 底层写路径返回错误时仅标记 `write_failed`：
    /// - 若 `KastronResponseBody` 尚未析构（`body_finished == false`），绝不提前释放仍在保护响应体资源的快照租约，
    ///   留待 Hyper 中止连接并先析构 `KastronResponseBody` 后自然释放；
    /// - 若 `KastronResponseBody` 早已析构结束，则可安全在锁外释放残余连接层租约。
    pub(crate) fn mark_wire_write_failed(&self) {
        let taken = {
            let mut slots = self
                .wire_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(active) = slots.active_request.as_mut() {
                active.write_failed = true;
                if active.body_finished {
                    slots.active_request.take()
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(mut active) = taken {
            let seq = active.req_seq;
            active.lease.release();
            drop(active);
            self.complete_seq(seq);
        }
    }

    /// 连接 I/O 析构时统一释放残余请求租约与升级连接租约（严格在锁外执行 `release` 与 `Drop`）。
    pub(crate) fn release_all_leases(&self) {
        let (req_opt, upg_opt) = {
            let mut slots = self
                .wire_leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (slots.active_request.take(), slots.upgrade_lease.take())
        };
        if let Some(mut active) = req_opt {
            let seq = active.req_seq;
            active.lease.release();
            drop(active);
            self.complete_seq(seq);
        }
        if let Some(mut upg) = upg_opt {
            upg.release();
            drop(upg);
        }
    }

    pub(crate) fn poll_upgrade_cancel(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut slots = self
            .wire_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(upg) = slots.upgrade_lease.as_mut() {
            upg.poll_cancelled(cx)
        } else {
            Poll::Pending
        }
    }

    pub(crate) fn poll_active_write_cancel(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut slots = self
            .wire_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(upg) = slots.upgrade_lease.as_mut() {
            if upg.poll_cancelled(cx).is_ready() {
                return Poll::Ready(());
            }
        }
        if let Some(active) = slots.active_request.as_mut() {
            if active.abort_on_drain_cancel {
                return active.lease.poll_cancelled(cx);
            }
        }
        Poll::Pending
    }

    pub(crate) fn poll_request_cancel(&self, req_seq: u64, cx: &mut Context<'_>) -> Poll<()> {
        let mut slots = self
            .wire_leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = slots.active_request.as_mut() {
            if active.req_seq == req_seq && active.abort_on_drain_cancel {
                return active.lease.poll_cancelled(cx);
            }
        }
        Poll::Pending
    }
}
