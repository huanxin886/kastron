mod framing;

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use http::{Request, StatusCode};
use hyper::body::Incoming;
use hyper::rt::{Read, ReadBufCursor, Write};
use tokio::time::{Sleep, sleep};
use tower_service::Service;

use crate::core::types::ClientPeerAddr;
use crate::http::body::response::ConnInFlightSignal;
use crate::http::edge::{WireRequestMeta, WireTargetState};
use crate::http::server::ConnIoLease;

use framing::{
    BodyFraming, HeadInspectOutcome, classify_buffered_head, find_crlf, parse_chunk_size_line,
};

pub(crate) const MAX_INSPECT_HEADER_BYTES: usize = 64 * 1024;
/// 与 Hyper 16 KiB chunk extension 上限对齐，统一对完整行与分段行执行严格字节上限。
const MAX_CHUNK_LINE_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub(crate) struct WireTaggingService<S> {
    pub(crate) inner: S,
    pub(crate) wire_queue: Arc<Mutex<VecDeque<WireTargetState>>>,
    pub(crate) conn_signal: Arc<ConnInFlightSignal>,
    pub(crate) peer_addr: SocketAddr,
}

impl<S> Service<Request<Incoming>> for WireTaggingService<S>
where
    S: Service<Request<Incoming>, Error = Infallible>,
{
    type Response = S::Response;
    type Error = Infallible;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Incoming>) -> Self::Future {
        let state = self
            .wire_queue
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(WireTargetState::Rejected {
                status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                reason: "request headers exceeded inspection limit or violated HTTP/1 framing",
                req_seq: None,
            });
        req.extensions_mut().insert(WireRequestMeta {
            state,
            conn_signal: Arc::clone(&self.conn_signal),
        });
        req.extensions_mut().insert(ClientPeerAddr(self.peer_addr));
        self.inner.call(req)
    }
}

#[derive(Clone, Copy, Debug)]
enum ChunkPhase {
    SizeLine,
    DataAndCrlf { remaining: u64 },
    Trailers,
}

#[derive(Clone, Copy, Debug)]
enum WireFrameState {
    ReadingHead,
    DeliveringFixed {
        req_seq: u64,
        remaining: u64,
    },
    DeliveringChunked {
        req_seq: u64,
        head_rem: usize,
        phase: ChunkPhase,
    },
    Passthrough,
}

/// 包装底层 `TokioIo<TcpStream>` 的传输层安全检查器：
/// 1. 在 `http::Uri` 截断前捕获原始 `request-target` 并校验 HTTP/1.x 帧边界；
/// 2. 持有连接许可 `ConnIoLease` 与停机信号，并在升级连接上持有快照租约，感知服务端停机与快照强取消；
/// 3. 在写路径上接入当前请求快照租约与强取消信号，并施加 `write_stall_timeout` 写进展期限。
pub(crate) struct Http1WireInspector<I> {
    io: I,
    buf: BytesMut,
    state: WireFrameState,
    eof_seen: bool,
    wire_queue: Arc<Mutex<VecDeque<WireTargetState>>>,
    conn_signal: Arc<ConnInFlightSignal>,
    conn_lease: ConnIoLease,
    write_stall_timeout: Duration,
    write_stall_sleep: Option<Pin<Box<Sleep>>>,
}

impl<I> Drop for Http1WireInspector<I> {
    fn drop(&mut self) {
        self.conn_signal.release_all_leases();
    }
}

impl<I> Http1WireInspector<I> {
    pub(crate) fn new(
        io: I,
        wire_queue: Arc<Mutex<VecDeque<WireTargetState>>>,
        conn_signal: Arc<ConnInFlightSignal>,
        conn_lease: ConnIoLease,
        write_stall_timeout: Duration,
    ) -> Self {
        Self {
            io,
            buf: BytesMut::with_capacity(4096),
            state: WireFrameState::ReadingHead,
            eof_seen: false,
            wire_queue,
            conn_signal,
            conn_lease,
            write_stall_timeout,
            write_stall_sleep: None,
        }
    }

    fn emit_from_buf(&mut self, mut cursor: ReadBufCursor<'_>, max_bytes: usize) -> usize {
        let n = max_bytes.min(self.buf.len()).min(cursor.remaining());
        if n == 0 {
            return 0;
        }
        let chunk = self.buf.split_to(n);
        cursor.put_slice(&chunk);
        n
    }

    fn check_read_abort(&self, cx: &mut Context<'_>) -> Option<io::Error> {
        let abort = |msg| Some(io::Error::new(io::ErrorKind::ConnectionAborted, msg));
        if self.conn_lease.registry.is_force_aborted() {
            return abort("server drain timeout elapsed");
        }
        if self.conn_signal.is_upgraded() {
            if self.conn_lease.registry.is_shutting_down() {
                return abort("server shutting down upgraded connection");
            }
            if self.conn_signal.poll_upgrade_cancel(cx).is_ready() {
                return abort("snapshot drain timeout elapsed for upgraded connection");
            }
            self.conn_lease
                .registry
                .register_io_waker(self.conn_lease.conn_id, cx.waker());
            if self.conn_lease.registry.is_shutting_down()
                || self.conn_lease.registry.is_force_aborted()
            {
                return abort("server shutting down upgraded connection");
            }
        }
        None
    }

    fn check_write_abort(&self, cx: &mut Context<'_>) -> Option<io::Error> {
        if let Some(err) = self.check_read_abort(cx) {
            return Some(err);
        }
        if self.conn_signal.poll_active_write_cancel(cx).is_ready() {
            return Some(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "snapshot drain timeout elapsed during response write",
            ));
        }
        None
    }

    fn check_write_stall_expired(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Some(sleep_fut) = self.write_stall_sleep.as_mut() {
            if sleep_fut.as_mut().poll(cx).is_ready() {
                self.write_stall_sleep = None;
                return Err(write_stall_timeout_err());
            }
        }
        Ok(())
    }

    fn arm_write_stall_timer(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.write_stall_sleep.is_none() {
            self.write_stall_sleep = Some(Box::pin(sleep(self.write_stall_timeout)));
        }
        let sleep_fut = self
            .write_stall_sleep
            .as_mut()
            .expect("write stall timer armed");
        if sleep_fut.as_mut().poll(cx).is_ready() {
            self.write_stall_sleep = None;
            return Err(write_stall_timeout_err());
        }
        Ok(())
    }
}

fn write_stall_timeout_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "connection write progress timed out under backpressure",
    )
}

fn invalid_chunk_framing_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed or oversized HTTP/1 chunked framing",
    )
}

impl<I: Read + Unpin> Read for Http1WireInspector<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        cursor: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;

        if let Some(err) = this.check_read_abort(cx) {
            return Poll::Ready(Err(err));
        }

        loop {
            if this.conn_signal.is_upgraded() {
                this.state = WireFrameState::Passthrough;
            }

            match this.state {
                WireFrameState::Passthrough => {
                    if !this.buf.is_empty() {
                        this.emit_from_buf(cursor, usize::MAX);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.io).poll_read(cx, cursor);
                }

                WireFrameState::DeliveringFixed { req_seq, remaining } => {
                    if remaining == 0 {
                        this.conn_signal.mark_emitted(req_seq);
                        this.state = WireFrameState::ReadingHead;
                        continue;
                    }
                    if this.buf.is_empty() {
                        match poll_read_into_bytes_mut(&mut this.io, cx, &mut this.buf)? {
                            Poll::Ready(0) => {
                                this.eof_seen = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(_) => {}
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let cap = remaining.min(usize::MAX as u64) as usize;
                    let emitted = this.emit_from_buf(cursor, cap);
                    let next_rem = remaining - emitted as u64;
                    this.state = if next_rem == 0 {
                        this.conn_signal.mark_emitted(req_seq);
                        WireFrameState::ReadingHead
                    } else {
                        WireFrameState::DeliveringFixed {
                            req_seq,
                            remaining: next_rem,
                        }
                    };
                    return Poll::Ready(Ok(()));
                }

                WireFrameState::DeliveringChunked {
                    req_seq,
                    head_rem,
                    phase,
                } => {
                    if head_rem > 0 {
                        if this.buf.is_empty() {
                            match poll_read_into_bytes_mut(&mut this.io, cx, &mut this.buf)? {
                                Poll::Ready(0) => {
                                    this.eof_seen = true;
                                    return Poll::Ready(Ok(()));
                                }
                                Poll::Ready(_) => {}
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        let emitted = this.emit_from_buf(cursor, head_rem);
                        this.state = WireFrameState::DeliveringChunked {
                            req_seq,
                            head_rem: head_rem - emitted,
                            phase,
                        };
                        return Poll::Ready(Ok(()));
                    }

                    match phase {
                        ChunkPhase::DataAndCrlf { remaining } => {
                            if remaining == 0 {
                                this.state = WireFrameState::DeliveringChunked {
                                    req_seq,
                                    head_rem: 0,
                                    phase: ChunkPhase::SizeLine,
                                };
                                continue;
                            }
                            if this.buf.is_empty() {
                                match poll_read_into_bytes_mut(&mut this.io, cx, &mut this.buf)? {
                                    Poll::Ready(0) => {
                                        this.eof_seen = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    Poll::Ready(_) => {}
                                    Poll::Pending => return Poll::Pending,
                                }
                            }
                            let cap = remaining.min(usize::MAX as u64) as usize;
                            let emitted = this.emit_from_buf(cursor, cap);
                            let next_rem = remaining - emitted as u64;
                            this.state = WireFrameState::DeliveringChunked {
                                req_seq,
                                head_rem: 0,
                                phase: if next_rem == 0 {
                                    ChunkPhase::SizeLine
                                } else {
                                    ChunkPhase::DataAndCrlf {
                                        remaining: next_rem,
                                    }
                                },
                            };
                            return Poll::Ready(Ok(()));
                        }
                        ChunkPhase::SizeLine => {
                            // 对完整行与分片行统一先判 `MAX_CHUNK_LINE_BYTES` 上限，超限或语法错误直接终止当前连接。
                            match find_crlf(&this.buf) {
                                Some(crlf_pos) => {
                                    if crlf_pos > MAX_CHUNK_LINE_BYTES {
                                        return Poll::Ready(Err(invalid_chunk_framing_err()));
                                    }
                                    let line = &this.buf[..crlf_pos];
                                    let Some(chunk_size) = parse_chunk_size_line(line) else {
                                        return Poll::Ready(Err(invalid_chunk_framing_err()));
                                    };
                                    let line_bytes = crlf_pos + 2;
                                    if chunk_size == 0 {
                                        this.state = WireFrameState::DeliveringChunked {
                                            req_seq,
                                            head_rem: line_bytes,
                                            phase: ChunkPhase::Trailers,
                                        };
                                    } else {
                                        let Some(data_plus_crlf) = chunk_size.checked_add(2) else {
                                            return Poll::Ready(Err(invalid_chunk_framing_err()));
                                        };
                                        this.state = WireFrameState::DeliveringChunked {
                                            req_seq,
                                            head_rem: line_bytes,
                                            phase: ChunkPhase::DataAndCrlf {
                                                remaining: data_plus_crlf,
                                            },
                                        };
                                    }
                                    continue;
                                }
                                None => {
                                    let unclosed_len = this
                                        .buf
                                        .strip_suffix(b"\r")
                                        .map_or(this.buf.len(), <[u8]>::len);
                                    if unclosed_len > MAX_CHUNK_LINE_BYTES || this.eof_seen {
                                        return Poll::Ready(Err(invalid_chunk_framing_err()));
                                    }
                                }
                            }
                            match poll_read_into_bytes_mut(&mut this.io, cx, &mut this.buf)? {
                                Poll::Ready(0) => {
                                    this.eof_seen = true;
                                    return Poll::Ready(Err(invalid_chunk_framing_err()));
                                }
                                Poll::Ready(_) => {}
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        ChunkPhase::Trailers => {
                            match find_crlf(&this.buf) {
                                Some(crlf_pos) => {
                                    if crlf_pos > MAX_INSPECT_HEADER_BYTES {
                                        return Poll::Ready(Err(invalid_chunk_framing_err()));
                                    }
                                    let line_bytes = crlf_pos + 2;
                                    if crlf_pos == 0 {
                                        this.state = WireFrameState::DeliveringFixed {
                                            req_seq,
                                            remaining: line_bytes as u64,
                                        };
                                    } else {
                                        this.state = WireFrameState::DeliveringChunked {
                                            req_seq,
                                            head_rem: line_bytes,
                                            phase: ChunkPhase::Trailers,
                                        };
                                    }
                                    continue;
                                }
                                None => {
                                    let unclosed_len = this
                                        .buf
                                        .strip_suffix(b"\r")
                                        .map_or(this.buf.len(), <[u8]>::len);
                                    if unclosed_len > MAX_INSPECT_HEADER_BYTES || this.eof_seen {
                                        return Poll::Ready(Err(invalid_chunk_framing_err()));
                                    }
                                }
                            }
                            match poll_read_into_bytes_mut(&mut this.io, cx, &mut this.buf)? {
                                Poll::Ready(0) => {
                                    this.eof_seen = true;
                                    return Poll::Ready(Err(invalid_chunk_framing_err()));
                                }
                                Poll::Ready(_) => {}
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                    }
                }

                WireFrameState::ReadingHead => {
                    if this.conn_signal.should_hold_next_head() {
                        this.conn_signal.register_waker(cx.waker());
                        if !this.conn_signal.should_hold_next_head() {
                            continue;
                        }
                        if this.eof_seen {
                            return Poll::Ready(Ok(()));
                        }
                        while this.buf.len() < MAX_INSPECT_HEADER_BYTES {
                            match poll_read_into_bytes_mut(&mut this.io, cx, &mut this.buf)? {
                                Poll::Ready(0) => {
                                    this.eof_seen = true;
                                    return Poll::Ready(Ok(()));
                                }
                                Poll::Ready(_) => continue,
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        return Poll::Pending;
                    }

                    if !this.buf.is_empty() {
                        match classify_buffered_head(&this.buf) {
                            HeadInspectOutcome::Complete {
                                head_len,
                                raw_target,
                                body_framing,
                            } => {
                                let req_seq = this.conn_signal.alloc_seq();
                                if let Ok(mut q) = this.wire_queue.lock() {
                                    q.push_back(WireTargetState::Captured {
                                        raw_target_bytes: raw_target,
                                        req_seq,
                                    });
                                }
                                this.state = match body_framing {
                                    BodyFraming::Fixed(body_len) => {
                                        match (head_len as u64).checked_add(body_len) {
                                            Some(total) => WireFrameState::DeliveringFixed {
                                                req_seq,
                                                remaining: total,
                                            },
                                            None => WireFrameState::Passthrough,
                                        }
                                    }
                                    BodyFraming::Chunked => WireFrameState::DeliveringChunked {
                                        req_seq,
                                        head_rem: head_len,
                                        phase: ChunkPhase::SizeLine,
                                    },
                                };
                                continue;
                            }
                            HeadInspectOutcome::RejectRequest { status, reason } => {
                                let req_seq = this.conn_signal.alloc_seq();
                                if let Ok(mut q) = this.wire_queue.lock() {
                                    q.push_back(WireTargetState::Rejected {
                                        status,
                                        reason,
                                        req_seq: Some(req_seq),
                                    });
                                }
                                this.state = WireFrameState::Passthrough;
                                continue;
                            }
                            HeadInspectOutcome::Partial => {
                                if this.buf.len() >= MAX_INSPECT_HEADER_BYTES || this.eof_seen {
                                    this.state = WireFrameState::Passthrough;
                                    continue;
                                }
                            }
                            HeadInspectOutcome::Malformed => {
                                this.state = WireFrameState::Passthrough;
                                continue;
                            }
                        }
                    } else if this.eof_seen {
                        return Poll::Ready(Ok(()));
                    }

                    match poll_read_into_bytes_mut(&mut this.io, cx, &mut this.buf)? {
                        Poll::Ready(0) => {
                            this.eof_seen = true;
                            if this.buf.is_empty() {
                                return Poll::Ready(Ok(()));
                            }
                            this.state = WireFrameState::Passthrough;
                        }
                        Poll::Ready(_) => {}
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl<I: Write + Unpin> Write for Http1WireInspector<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(err) = this.check_write_abort(cx) {
            this.conn_signal.mark_wire_write_failed();
            return Poll::Ready(Err(err));
        }
        if let Err(err) = this.check_write_stall_expired(cx) {
            this.conn_signal.mark_wire_write_failed();
            return Poll::Ready(Err(err));
        }

        match Pin::new(&mut this.io).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 || buf.is_empty() {
                    this.write_stall_sleep = None;
                }
                if n > 0 {
                    let actual = n.min(buf.len());
                    this.conn_signal.on_wire_write_bytes(&buf[..actual]);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => {
                this.write_stall_sleep = None;
                this.conn_signal.mark_wire_write_failed();
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                if let Err(err) = this.arm_write_stall_timer(cx) {
                    this.conn_signal.mark_wire_write_failed();
                    return Poll::Ready(Err(err));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(err) = this.check_write_abort(cx) {
            this.conn_signal.mark_wire_write_failed();
            return Poll::Ready(Err(err));
        }
        if let Err(err) = this.check_write_stall_expired(cx) {
            this.conn_signal.mark_wire_write_failed();
            return Poll::Ready(Err(err));
        }

        match Pin::new(&mut this.io).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                this.write_stall_sleep = None;
                this.conn_signal.on_wire_flush_complete();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                this.write_stall_sleep = None;
                this.conn_signal.mark_wire_write_failed();
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                if let Err(err) = this.arm_write_stall_timer(cx) {
                    this.conn_signal.mark_wire_write_failed();
                    return Poll::Ready(Err(err));
                }
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_stall_sleep = None;
        if let Some(err) = this.check_write_abort(cx) {
            let _ = Pin::new(&mut this.io).poll_shutdown(cx);
            this.conn_signal.mark_wire_write_failed();
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(err) = this.check_write_abort(cx) {
            this.conn_signal.mark_wire_write_failed();
            return Poll::Ready(Err(err));
        }
        if let Err(err) = this.check_write_stall_expired(cx) {
            this.conn_signal.mark_wire_write_failed();
            return Poll::Ready(Err(err));
        }

        let total_len: usize = bufs.iter().map(|s| s.len()).sum();
        match Pin::new(&mut this.io).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                if n > 0 || total_len == 0 {
                    this.write_stall_sleep = None;
                }
                if n > 0 {
                    this.conn_signal.on_wire_write_vectored_bytes(bufs, n);
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => {
                this.write_stall_sleep = None;
                this.conn_signal.mark_wire_write_failed();
                Poll::Ready(Err(err))
            }
            Poll::Pending => {
                if let Err(err) = this.arm_write_stall_timer(cx) {
                    this.conn_signal.mark_wire_write_failed();
                    return Poll::Ready(Err(err));
                }
                Poll::Pending
            }
        }
    }
}

fn poll_read_into_bytes_mut<I: Read + Unpin>(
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
