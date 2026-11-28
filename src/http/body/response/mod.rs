pub(crate) mod conn_signal;

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Buf;
use http_body::{Body as HttpBody, Frame, SizeHint};
use pin_project_lite::pin_project;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::{Sleep, sleep};

use crate::core::error::run_in_sanitized_panic_scope;
use crate::core::types::RequestOutcomeTracker;
use crate::http::body::request::RequestBodyTracker;
use crate::http::edge::admission::AdmissionPermit;

pub(crate) use conn_signal::{ConnInFlightSignal, WireTransferableLease};

/// 零成本响应流租约槽位抽象（M0 默认为 `()`，零字节存储开销；M2 可注入 `SnapshotLease`）。
///
/// 框架保证每个 `KastronResponseBody` 实例在其完整生命周期内至多调用一次 [`ResponseLease::release`]。
pub trait ResponseLease {
    fn release(&mut self);

    /// 轮询租约是否因快照排空超时被强制取消（默认永不取消，ZST `()` 零开销）。
    #[inline]
    fn poll_cancelled(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

impl ResponseLease for () {
    #[inline]
    fn release(&mut self) {}
}

/// 响应体流轮询错误，确保提交后流空闲超时、请求体超限、排空强取消或捕获到 panic 时使底层 HTTP 连接立即中止流而非伪造正常 EOF。
#[derive(Debug)]
pub enum ResponseBodyError<E = axum::Error> {
    Inner(E),
    StreamIdleTimeout,
    RequestBodyLimitExceeded,
    PolledAfterPanic,
    DrainCancelled,
}

impl<E: fmt::Display> fmt::Display for ResponseBodyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inner(err) => fmt::Display::fmt(err, f),
            Self::StreamIdleTimeout => f.write_str("response body stream idle timeout exceeded"),
            Self::RequestBodyLimitExceeded => {
                f.write_str("response stream aborted after inbound request body exceeded limit")
            }
            Self::PolledAfterPanic => {
                f.write_str("response body stream aborted after sanitized panic")
            }
            Self::DrainCancelled => {
                f.write_str("response body stream aborted after snapshot drain timeout")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ResponseBodyError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inner(err) => Some(err),
            Self::StreamIdleTimeout
            | Self::RequestBodyLimitExceeded
            | Self::PolledAfterPanic
            | Self::DrainCancelled => None,
        }
    }
}

enum CancelAction {
    AbortTask(AbortHandle),
    Custom(Box<dyn FnOnce() + Send + Sync + 'static>),
}

/// 绑定在响应体生命周期上的上游转发任务取消守卫。
///
/// 可通过 `guard.attach_to_response(&mut res)` 挂载到业务 `Response`，由 Edge 出口自动移交至 `KastronResponseBody`；
/// 当客户端中途断连、写背压阻塞超时、流空闲超时、流超限或最后一个守卫句柄释放时立即同步中止上游任务。
#[derive(Clone)]
pub struct StreamCancelGuard {
    action: Arc<std::sync::Mutex<Option<CancelAction>>>,
}

impl fmt::Debug for StreamCancelGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let armed = self
            .action
            .lock()
            .map(|slot| slot.is_some())
            .unwrap_or(false);
        f.debug_struct("StreamCancelGuard")
            .field("armed", &armed)
            .finish()
    }
}

impl StreamCancelGuard {
    pub fn from_abort_handle(handle: AbortHandle) -> Self {
        Self {
            action: Arc::new(std::sync::Mutex::new(Some(CancelAction::AbortTask(handle)))),
        }
    }

    pub fn from_join_handle<T>(handle: &JoinHandle<T>) -> Self {
        Self::from_abort_handle(handle.abort_handle())
    }

    pub fn new(on_cancel: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self {
            action: Arc::new(std::sync::Mutex::new(Some(CancelAction::Custom(Box::new(
                on_cancel,
            ))))),
        }
    }

    pub fn attach_to_response(self, response: &mut Response) {
        response.extensions_mut().insert(self);
    }

    pub fn cancel_now(&self) {
        let taken = self.action.lock().ok().and_then(|mut slot| slot.take());
        if let Some(action) = taken {
            let _ = run_in_sanitized_panic_scope(move || match action {
                CancelAction::AbortTask(handle) => handle.abort(),
                CancelAction::Custom(cb) => cb(),
            });
        }
    }
}

impl Drop for StreamCancelGuard {
    fn drop(&mut self) {
        if let Some(mutex) = Arc::get_mut(&mut self.action) {
            if let Ok(slot) = mutex.get_mut() {
                if let Some(action) = slot.take() {
                    let _ = run_in_sanitized_panic_scope(move || match action {
                        CancelAction::AbortTask(handle) => handle.abort(),
                        CancelAction::Custom(cb) => cb(),
                    });
                }
            }
        }
    }
}

#[cfg(feature = "logging")]
pub(crate) type ResponseLogSlot = Option<crate::logging::RequestBodyLogGuard>;
#[cfg(not(feature = "logging"))]
pub(crate) type ResponseLogSlot = ();

#[inline]
fn finish_log_slot(slot: &mut ResponseLogSlot, kind: TerminalKind, hit_limit: bool) {
    #[cfg(feature = "logging")]
    if let Some(lg) = slot.take() {
        if hit_limit {
            lg.emit_limit_exceeded();
        } else {
            match kind {
                TerminalKind::Completed => lg.emit_body_completed(),
                TerminalKind::FailedOrTimedOut | TerminalKind::Dropped => {
                    lg.emit_stream_aborted();
                }
            }
        }
    }
    #[cfg(not(feature = "logging"))]
    {
        let _ = (slot, kind, hit_limit);
    }
}

pub(crate) struct ResponseLifecycleContext {
    pub(crate) outcome: Arc<RequestOutcomeTracker>,
    pub(crate) body_tracker: Option<Arc<RequestBodyTracker>>,
    pub(crate) abort_on_body_limit: bool,
    pub(crate) abort_on_drain_cancel: bool,
    pub(crate) stream_idle_timeout: Option<Duration>,
    pub(crate) cancel_guard: Option<StreamCancelGuard>,
    pub(crate) conn_req: Option<(Arc<ConnInFlightSignal>, u64)>,
    pub(crate) pre_probed_end_stream: Option<bool>,
    pub(crate) log_guard: ResponseLogSlot,
}

pin_project! {
    /// 核心响应体包装：直接内联零开销租约 `L`（单次释放保证）、并发许可守卫、有界流空闲超时与上游任务取消守卫。
    ///
    /// 空响应与末帧不会在构造或产出末帧当拍提前释放租约，而是推迟至消费者确认读毕（或 Drop）
    /// 以及连接层 `poll_flush` 写出完成时才释放，杜绝写出完成前旧快照提前停机。
    pub struct KastronResponseBody<B = Body, L: ResponseLease = ()> {
        #[pin]
        inner: Option<B>,
        #[pin]
        idle_sleep: Option<Sleep>,
        stream_idle_timeout: Option<Duration>,
        lease: L,
        lease_released: bool,
        permit: Option<AdmissionPermit>,
        cancel_guard: Option<StreamCancelGuard>,
        outcome: Option<Arc<RequestOutcomeTracker>>,
        body_tracker: Option<Arc<RequestBodyTracker>>,
        conn_req: Option<(Arc<ConnInFlightSignal>, u64)>,
        log_guard: ResponseLogSlot,
        abort_on_body_limit: bool,
        abort_on_drain_cancel: bool,
        panicked: AtomicBool,
        empty_completed: bool,
        eof_delivered: bool,
        terminated: bool,
    }

    impl<B, L: ResponseLease> PinnedDrop for KastronResponseBody<B, L> {
        fn drop(mut this: Pin<&mut Self>) {
            let kind = if this.empty_completed || this.eof_delivered {
                TerminalKind::Completed
            } else {
                TerminalKind::Dropped
            };
            this.as_mut().finish_resources(kind);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TerminalKind {
    Completed,
    FailedOrTimedOut,
    Dropped,
}

impl<B, L> KastronResponseBody<B, L>
where
    B: HttpBody,
    L: ResponseLease,
{
    pub fn with_lease(inner: B, lease: L, permit: Option<OwnedSemaphorePermit>) -> Self {
        Self::with_lease_and_context(inner, lease, permit.map(AdmissionPermit::from_global), None)
    }

    pub(crate) fn with_lease_and_context(
        inner: B,
        lease: L,
        permit: Option<AdmissionPermit>,
        ctx: Option<ResponseLifecycleContext>,
    ) -> Self {
        let pre_probed = ctx.as_ref().and_then(|c| c.pre_probed_end_stream);
        let (is_empty, init_panicked) = match pre_probed {
            Some(empty) => (empty, false),
            None => match run_in_sanitized_panic_scope(|| inner.is_end_stream()) {
                Ok(empty) => (empty, false),
                Err(()) => (false, true),
            },
        };

        let (
            outcome,
            body_tracker,
            abort_on_body_limit,
            abort_on_drain_cancel,
            stream_idle_timeout,
            mut cancel_guard,
            conn_req,
            log_guard,
        ) = match ctx {
            Some(c) => (
                Some(c.outcome),
                c.body_tracker,
                c.abort_on_body_limit,
                c.abort_on_drain_cancel,
                c.stream_idle_timeout,
                c.cancel_guard,
                c.conn_req,
                c.log_guard,
            ),
            None => (
                None,
                None,
                false,
                true,
                None,
                None,
                None,
                ResponseLogSlot::default(),
            ),
        };

        // 空响应仅立即触发上游取消守卫，租约与统计留待响应体实际轮询/析构或连接层 flush 确认后再释放。
        if is_empty {
            if let Some(guard) = cancel_guard.take() {
                guard.cancel_now();
            }
        }

        Self {
            inner: Some(inner),
            idle_sleep: None,
            stream_idle_timeout,
            lease,
            lease_released: false,
            permit,
            cancel_guard,
            outcome,
            body_tracker,
            conn_req,
            log_guard,
            abort_on_body_limit,
            abort_on_drain_cancel,
            panicked: AtomicBool::new(init_panicked),
            empty_completed: is_empty,
            eof_delivered: false,
            terminated: false,
        }
    }

    pub fn with_cancel_guard(mut self, guard: StreamCancelGuard) -> Self {
        if self.terminated || self.empty_completed {
            guard.cancel_now();
        } else {
            self.cancel_guard = Some(guard);
        }
        self
    }
}

impl<B, L: ResponseLease> KastronResponseBody<B, L> {
    fn should_abort_for_inbound_limit(&self) -> bool {
        self.abort_on_body_limit
            && self
                .body_tracker
                .as_ref()
                .is_some_and(|bt| bt.is_limit_exceeded())
    }

    fn finish_resources(self: Pin<&mut Self>, kind: TerminalKind) {
        let mut this = self.project();
        if *this.terminated {
            return;
        }
        *this.terminated = true;
        this.idle_sleep.set(None);

        if let Some(guard) = this.cancel_guard.take() {
            guard.cancel_now();
        }

        let _ = run_in_sanitized_panic_scope(|| {
            this.inner.set(None);
        });

        if !*this.lease_released {
            *this.lease_released = true;
            let _ = run_in_sanitized_panic_scope(|| {
                this.lease.release();
            });
        }

        let _ = this.permit.take();

        if let Some((sig, seq)) = this.conn_req.take() {
            match kind {
                TerminalKind::Completed => {
                    // 若连接层已托管该请求的快照租约，由 `Http1WireInspector::poll_flush` 确认写出完成后再释放与推进序号。
                    if !sig.mark_body_finished(seq) {
                        sig.complete_seq(seq);
                    }
                }
                TerminalKind::FailedOrTimedOut | TerminalKind::Dropped => {
                    sig.abort_request_lease(seq);
                    sig.complete_seq(seq);
                }
            }
        }

        let hit_limit = this
            .body_tracker
            .as_ref()
            .is_some_and(|bt| bt.is_limit_exceeded());

        if let Some(outcome) = this.outcome.take() {
            if hit_limit {
                outcome.finish_limit_exceeded();
            } else {
                match kind {
                    TerminalKind::Completed => outcome.finish_completed(),
                    TerminalKind::FailedOrTimedOut | TerminalKind::Dropped => {
                        outcome.finish_cancelled();
                    }
                }
            }
        }

        finish_log_slot(this.log_guard, kind, hit_limit);
    }
}

impl<B, L> HttpBody for KastronResponseBody<B, L>
where
    B: HttpBody,
    B::Data: Buf,
    L: ResponseLease,
{
    type Data = B::Data;
    type Error = ResponseBodyError<B::Error>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.terminated {
            return Poll::Ready(None);
        }

        if self.empty_completed || self.eof_delivered {
            self.finish_resources(TerminalKind::Completed);
            return Poll::Ready(None);
        }

        if self.panicked.load(Ordering::Acquire) {
            self.finish_resources(TerminalKind::FailedOrTimedOut);
            return Poll::Ready(Some(Err(ResponseBodyError::PolledAfterPanic)));
        }

        if self.should_abort_for_inbound_limit() {
            self.finish_resources(TerminalKind::FailedOrTimedOut);
            return Poll::Ready(Some(Err(ResponseBodyError::RequestBodyLimitExceeded)));
        }

        let drain_cancelled = if self.abort_on_drain_cancel {
            let this = self.as_mut().project();
            let local_cancelled = !*this.lease_released && this.lease.poll_cancelled(cx).is_ready();
            let wire_cancelled = this
                .conn_req
                .as_ref()
                .is_some_and(|(sig, seq)| sig.poll_request_cancel(*seq, cx).is_ready());
            local_cancelled || wire_cancelled
        } else {
            false
        };
        if drain_cancelled {
            self.finish_resources(TerminalKind::FailedOrTimedOut);
            return Poll::Ready(Some(Err(ResponseBodyError::DrainCancelled)));
        }

        let timer_expired = {
            let mut this = self.as_mut().project();
            if let Some(sleep_pin) = this.idle_sleep.as_mut().as_pin_mut() {
                sleep_pin.poll(cx).is_ready()
            } else {
                false
            }
        };
        if timer_expired {
            self.finish_resources(TerminalKind::FailedOrTimedOut);
            return Poll::Ready(Some(Err(ResponseBodyError::StreamIdleTimeout)));
        }

        let poll_outcome = {
            let mut this = self.as_mut().project();
            let Some(mut inner_pin) = this.inner.as_mut().as_pin_mut() else {
                return Poll::Ready(None);
            };
            run_in_sanitized_panic_scope(|| {
                let end_before = inner_pin.is_end_stream();
                if end_before {
                    return (Poll::Ready(None), true);
                }
                let polled = inner_pin.as_mut().poll_frame(cx);
                let now_end =
                    matches!(&polled, Poll::Ready(Some(Ok(_)))) && inner_pin.is_end_stream();
                (polled, now_end)
            })
        };

        if self.should_abort_for_inbound_limit() {
            self.finish_resources(TerminalKind::FailedOrTimedOut);
            return Poll::Ready(Some(Err(ResponseBodyError::RequestBodyLimitExceeded)));
        }

        match poll_outcome {
            Ok((Poll::Ready(Some(Ok(frame))), reached_end)) => {
                let is_non_empty = match frame.data_ref() {
                    Some(data) => data.remaining() > 0,
                    None => true,
                };
                if reached_end {
                    // 末帧产出时不立即释放租约，留待下次 `poll_frame` 返回 `None`、主体 Drop 或连接层 `poll_flush` 确认写出后释放。
                    let mut this = self.as_mut().project();
                    this.idle_sleep.set(None);
                    *this.eof_delivered = true;
                } else if is_non_empty {
                    self.as_mut().project().idle_sleep.set(None);
                } else {
                    let mut this = self.as_mut().project();
                    if this.idle_sleep.is_none() {
                        if let Some(timeout) = *this.stream_idle_timeout {
                            this.idle_sleep.set(Some(sleep(timeout)));
                            if let Some(sleep_pin) = this.idle_sleep.as_mut().as_pin_mut() {
                                if sleep_pin.poll(cx).is_ready() {
                                    self.finish_resources(TerminalKind::FailedOrTimedOut);
                                    return Poll::Ready(Some(Err(
                                        ResponseBodyError::StreamIdleTimeout,
                                    )));
                                }
                            }
                        }
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Ok((Poll::Ready(Some(Err(err))), _)) => {
                self.finish_resources(TerminalKind::FailedOrTimedOut);
                Poll::Ready(Some(Err(ResponseBodyError::Inner(err))))
            }
            Ok((Poll::Ready(None), _)) => {
                self.finish_resources(TerminalKind::Completed);
                Poll::Ready(None)
            }
            Ok((Poll::Pending, _)) => {
                let expired_now = {
                    let mut this = self.as_mut().project();
                    if this.idle_sleep.is_none() {
                        if let Some(timeout) = *this.stream_idle_timeout {
                            this.idle_sleep.set(Some(sleep(timeout)));
                        }
                    }
                    if let Some(sleep_pin) = this.idle_sleep.as_mut().as_pin_mut() {
                        sleep_pin.poll(cx).is_ready()
                    } else {
                        false
                    }
                };
                if expired_now {
                    self.finish_resources(TerminalKind::FailedOrTimedOut);
                    return Poll::Ready(Some(Err(ResponseBodyError::StreamIdleTimeout)));
                }
                Poll::Pending
            }
            Err(()) => {
                self.panicked.store(true, Ordering::Release);
                self.finish_resources(TerminalKind::FailedOrTimedOut);
                Poll::Ready(Some(Err(ResponseBodyError::PolledAfterPanic)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        if self.terminated || self.empty_completed || self.eof_delivered {
            return true;
        }
        if self.panicked.load(Ordering::Acquire) {
            // 捕获 panic 后绝不能返回 `true`（否则 Hyper 会当作正常流结束写出 `0\r\n\r\n`），
            // 返回 `false` 驱动后续 `poll_frame` 返回 `Err(PolledAfterPanic)` 中止连接。
            return false;
        }
        match &self.inner {
            Some(inner) => match run_in_sanitized_panic_scope(|| inner.is_end_stream()) {
                Ok(end) => end,
                Err(()) => {
                    self.panicked.store(true, Ordering::Release);
                    false
                }
            },
            None => true,
        }
    }

    fn size_hint(&self) -> SizeHint {
        if self.terminated || self.empty_completed || self.eof_delivered {
            return SizeHint::with_exact(0);
        }
        if self.panicked.load(Ordering::Acquire) {
            return SizeHint::default();
        }
        match &self.inner {
            Some(inner) => match run_in_sanitized_panic_scope(|| inner.size_hint()) {
                Ok(hint) => hint,
                Err(()) => {
                    self.panicked.store(true, Ordering::Release);
                    SizeHint::default()
                }
            },
            None => SizeHint::with_exact(0),
        }
    }
}
