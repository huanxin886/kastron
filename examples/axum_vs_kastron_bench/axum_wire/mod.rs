//! 原生 Axum 等价对照端：HTTP/1.1 Wire Fail-Closed 目标留存、TE+CL 拦截、RFC 3986/Host 校验与头清理。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use axum::http::StatusCode;
use bytes::{Bytes, BytesMut};
use hyper::rt::{Read, ReadBufCursor, Write};

pub const MAX_INSPECT_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub enum AxumWireTargetState {
    Captured {
        raw_target: Bytes,
        req_seq: u64,
    },
    Rejected {
        status: StatusCode,
        reason: &'static str,
        req_seq: Option<u64>,
    },
}

#[derive(Clone)]
pub struct AxumWireMeta {
    pub state: AxumWireTargetState,
    pub conn_signal: Arc<ConnSignal>,
}

#[derive(Default)]
pub struct ConnSignal {
    next_seq: AtomicU64,
    emitted_seq: AtomicU64,
    completed_seq: AtomicU64,
    waker: Mutex<Option<Waker>>,
}

impl ConnSignal {
    pub fn alloc_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::Relaxed) + 1
    }
    pub fn mark_emitted(&self, seq: u64) {
        self.emitted_seq.store(seq, Ordering::Release);
    }
    pub fn complete_seq(&self, seq: u64) {
        let _ = self.completed_seq.fetch_max(seq, Ordering::AcqRel);
        if let Ok(mut slot) = self.waker.lock() {
            if let Some(w) = slot.take() {
                w.wake();
            }
        }
    }
    pub fn should_hold_next_head(&self) -> bool {
        self.emitted_seq.load(Ordering::Acquire) > self.completed_seq.load(Ordering::Acquire)
    }
    pub fn register_waker(&self, waker: &Waker) {
        if let Ok(mut slot) = self.waker.lock() {
            if slot.as_ref().is_none_or(|w| !w.will_wake(waker)) {
                *slot = Some(waker.clone());
            }
        }
    }
}

#[derive(Clone, Copy)]
enum FrameState {
    ReadingHead,
    Fixed {
        req_seq: u64,
        remaining: u64,
    },
    Chunked {
        req_seq: u64,
        head_rem: usize,
        chunk_rem: u64,
        in_size: bool,
    },
    Passthrough,
}

pub struct AxumWireInspector<I> {
    io: I,
    buf: BytesMut,
    state: FrameState,
    eof_seen: bool,
    queue: Arc<Mutex<VecDeque<AxumWireTargetState>>>,
    signal: Arc<ConnSignal>,
}

impl<I> AxumWireInspector<I> {
    pub fn new(
        io: I,
        queue: Arc<Mutex<VecDeque<AxumWireTargetState>>>,
        signal: Arc<ConnSignal>,
    ) -> Self {
        Self {
            io,
            buf: BytesMut::with_capacity(4096),
            state: FrameState::ReadingHead,
            eof_seen: false,
            queue,
            signal,
        }
    }

    fn emit(&mut self, mut cursor: ReadBufCursor<'_>, max_bytes: usize) -> usize {
        let n = max_bytes.min(self.buf.len()).min(cursor.remaining());
        if n == 0 {
            return 0;
        }
        let chunk = self.buf.split_to(n);
        cursor.put_slice(&chunk);
        n
    }
}

fn read_into_buf<I: Read + Unpin>(
    io: &mut I,
    cx: &mut Context<'_>,
    dst: &mut BytesMut,
) -> Poll<io::Result<usize>> {
    let mut temp = [0u8; 4096];
    let mut rb = hyper::rt::ReadBuf::new(&mut temp);
    match Pin::new(io).poll_read(cx, rb.unfilled()) {
        Poll::Ready(Ok(())) => {
            let filled = rb.filled();
            let n = filled.len();
            if n > 0 {
                dst.extend_from_slice(filled);
            }
            Poll::Ready(Ok(n))
        }
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Pending => Poll::Pending,
    }
}

enum HeadOutcome {
    Complete {
        head_len: usize,
        raw_target: Bytes,
        has_te: bool,
        cl: Option<u64>,
    },
    Reject {
        status: StatusCode,
        reason: &'static str,
    },
    Partial,
    Malformed,
}

fn inspect_head_framing(buf: &[u8]) -> HeadOutcome {
    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > MAX_INSPECT_HEADER_BYTES {
            HeadOutcome::Reject {
                status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                reason: "headers exceed limit",
            }
        } else {
            HeadOutcome::Partial
        };
    };
    let head_len = head_end + 4;
    if head_len > MAX_INSPECT_HEADER_BYTES {
        return HeadOutcome::Reject {
            status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            reason: "headers exceed limit",
        };
    }
    let Ok(head_str) = std::str::from_utf8(&buf[..head_end]) else {
        return HeadOutcome::Malformed;
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return HeadOutcome::Malformed;
    };
    let Some(raw_target) = req_line.split(' ').nth(1) else {
        return HeadOutcome::Malformed;
    };
    let raw_target = Bytes::copy_from_slice(raw_target.as_bytes());
    let mut has_te = false;
    let mut has_cl = false;
    let mut cl: Option<u64> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                has_cl = true;
                if let Ok(n) = v.trim().parse::<u64>() {
                    if cl.is_some_and(|p| p != n) {
                        return HeadOutcome::Reject {
                            status: StatusCode::BAD_REQUEST,
                            reason: "conflicting content-length",
                        };
                    }
                    cl = Some(n);
                } else {
                    return HeadOutcome::Reject {
                        status: StatusCode::BAD_REQUEST,
                        reason: "invalid content-length",
                    };
                }
            }
        }
    }
    if has_te && has_cl {
        return HeadOutcome::Reject {
            status: StatusCode::BAD_REQUEST,
            reason: "conflicting transfer-encoding and content-length headers",
        };
    }
    HeadOutcome::Complete {
        head_len,
        raw_target,
        has_te,
        cl,
    }
}

impl<I: Read + Unpin> Read for AxumWireInspector<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        cursor: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match this.state {
                FrameState::Passthrough => {
                    if !this.buf.is_empty() {
                        this.emit(cursor, usize::MAX);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.io).poll_read(cx, cursor);
                }
                FrameState::Fixed { req_seq, remaining } => {
                    if remaining == 0 {
                        this.signal.mark_emitted(req_seq);
                        this.state = FrameState::ReadingHead;
                        continue;
                    }
                    if this.buf.is_empty() {
                        match read_into_buf(&mut this.io, cx, &mut this.buf)? {
                            Poll::Ready(0) => {
                                this.eof_seen = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(_) => {}
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let n = this.emit(cursor, remaining.min(usize::MAX as u64) as usize);
                    let next = remaining - n as u64;
                    this.state = if next == 0 {
                        this.signal.mark_emitted(req_seq);
                        FrameState::ReadingHead
                    } else {
                        FrameState::Fixed {
                            req_seq,
                            remaining: next,
                        }
                    };
                    return Poll::Ready(Ok(()));
                }
                FrameState::Chunked {
                    req_seq,
                    head_rem,
                    chunk_rem,
                    in_size,
                } => {
                    if head_rem > 0 {
                        if this.buf.is_empty() {
                            match read_into_buf(&mut this.io, cx, &mut this.buf)? {
                                Poll::Ready(0) => {
                                    this.eof_seen = true;
                                    return Poll::Ready(Ok(()));
                                }
                                Poll::Ready(_) => {}
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        let n = this.emit(cursor, head_rem);
                        this.state = FrameState::Chunked {
                            req_seq,
                            head_rem: head_rem - n,
                            chunk_rem,
                            in_size,
                        };
                        return Poll::Ready(Ok(()));
                    }
                    if !in_size && chunk_rem > 0 {
                        if this.buf.is_empty() {
                            match read_into_buf(&mut this.io, cx, &mut this.buf)? {
                                Poll::Ready(0) => {
                                    this.eof_seen = true;
                                    return Poll::Ready(Ok(()));
                                }
                                Poll::Ready(_) => {}
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        let n = this.emit(cursor, chunk_rem.min(usize::MAX as u64) as usize);
                        let next = chunk_rem - n as u64;
                        this.state = FrameState::Chunked {
                            req_seq,
                            head_rem: 0,
                            chunk_rem: next,
                            in_size: next == 0,
                        };
                        return Poll::Ready(Ok(()));
                    }
                    if let Some(crlf) = this.buf.windows(2).position(|w| w == b"\r\n") {
                        if crlf > MAX_CHUNK_LINE_BYTES {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "chunk size line too large",
                            )));
                        }
                        let line = std::str::from_utf8(&this.buf[..crlf]).unwrap_or("");
                        let hex = line.split(';').next().unwrap_or("").trim();
                        let Ok(sz) = u64::from_str_radix(hex, 16) else {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid chunk size",
                            )));
                        };
                        if sz == 0 {
                            if let Some(end) =
                                this.buf[crlf + 2..].windows(2).position(|w| w == b"\r\n")
                            {
                                this.state = FrameState::Fixed {
                                    req_seq,
                                    remaining: (crlf + 2 + end + 2) as u64,
                                };
                                continue;
                            }
                            if this.buf.len() > MAX_INSPECT_HEADER_BYTES || this.eof_seen {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "chunk trailers too large",
                                )));
                            }
                        } else {
                            this.state = FrameState::Chunked {
                                req_seq,
                                head_rem: crlf + 2,
                                chunk_rem: sz + 2,
                                in_size: false,
                            };
                            continue;
                        }
                    } else if this.buf.len() > MAX_CHUNK_LINE_BYTES || this.eof_seen {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk size line too large",
                        )));
                    }
                    match read_into_buf(&mut this.io, cx, &mut this.buf)? {
                        Poll::Ready(0) => {
                            this.eof_seen = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "eof in chunk",
                            )));
                        }
                        Poll::Ready(_) => {}
                        Poll::Pending => return Poll::Pending,
                    }
                }
                FrameState::ReadingHead => {
                    if this.signal.should_hold_next_head() {
                        this.signal.register_waker(cx.waker());
                        if !this.signal.should_hold_next_head() {
                            continue;
                        }
                        if this.eof_seen {
                            return Poll::Ready(Ok(()));
                        }
                        match read_into_buf(&mut this.io, cx, &mut this.buf)? {
                            Poll::Ready(0) => {
                                this.eof_seen = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(_) => return Poll::Pending,
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    if !this.buf.is_empty() {
                        match inspect_head_framing(&this.buf) {
                            HeadOutcome::Complete {
                                head_len,
                                raw_target,
                                has_te,
                                cl,
                            } => {
                                let req_seq = this.signal.alloc_seq();
                                if let Ok(mut q) = this.queue.lock() {
                                    q.push_back(AxumWireTargetState::Captured {
                                        raw_target,
                                        req_seq,
                                    });
                                }
                                this.state = if has_te {
                                    FrameState::Chunked {
                                        req_seq,
                                        head_rem: head_len,
                                        chunk_rem: 0,
                                        in_size: true,
                                    }
                                } else {
                                    FrameState::Fixed {
                                        req_seq,
                                        remaining: (head_len as u64)
                                            .saturating_add(cl.unwrap_or(0)),
                                    }
                                };
                                continue;
                            }
                            HeadOutcome::Reject { status, reason } => {
                                let req_seq = this.signal.alloc_seq();
                                if let Ok(mut q) = this.queue.lock() {
                                    q.push_back(AxumWireTargetState::Rejected {
                                        status,
                                        reason,
                                        req_seq: Some(req_seq),
                                    });
                                }
                                this.state = FrameState::Passthrough;
                                continue;
                            }
                            HeadOutcome::Partial => {}
                            HeadOutcome::Malformed => {
                                this.state = FrameState::Passthrough;
                                continue;
                            }
                        }
                    } else if this.eof_seen {
                        return Poll::Ready(Ok(()));
                    }
                    match read_into_buf(&mut this.io, cx, &mut this.buf)? {
                        Poll::Ready(0) => {
                            this.eof_seen = true;
                            if this.buf.is_empty() {
                                return Poll::Ready(Ok(()));
                            }
                            this.state = FrameState::Passthrough;
                        }
                        Poll::Ready(_) => {}
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl<I: Write + Unpin> Write for AxumWireInspector<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
}

mod validation;
pub use validation::{sanitize_headers, validate_target_and_host};
