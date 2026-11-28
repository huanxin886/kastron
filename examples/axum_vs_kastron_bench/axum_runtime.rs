//! 原生 Axum 等价对照端：作用域脱敏 Panic 保护、Body 帧超时/硬上限、响应体许可守卫与 JSON 错误。

use std::any::Any;
use std::cell::Cell;
use std::convert::Infallible;
use std::future::Future;
use std::io::{self, Write as _};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Once};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::FromRequest;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::response::Response;
use bytes::{Buf, Bytes};
use http_body::{Body as HttpBody, Frame, SizeHint};
use pin_project_lite::pin_project;
use serde::de::DeserializeOwned;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Sleep, sleep};

#[path = "axum_wire/mod.rs"]
pub mod axum_wire;

pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

thread_local! {
    static AXUM_PANIC_SCOPE: Cell<usize> = const { Cell::new(0) };
}
static AXUM_HOOK_ONCE: Once = Once::new();

struct AxumPanicGuard;
impl AxumPanicGuard {
    fn enter() -> Self {
        AXUM_PANIC_SCOPE.with(|d| d.set(d.get().saturating_add(1)));
        Self
    }
}
impl Drop for AxumPanicGuard {
    fn drop(&mut self) {
        AXUM_PANIC_SCOPE.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

pub fn install_axum_panic_hook() {
    AXUM_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if AXUM_PANIC_SCOPE.with(|d| d.get() > 0) {
                let _ = writeln!(
                    std::io::stderr(),
                    "axum-equiv: panic intercepted and sanitized"
                );
            } else {
                prev(info);
            }
        }));
    });
}

fn drop_payload_safely(mut payload: Box<dyn Any + Send + 'static>) {
    install_axum_panic_hook();
    let _g = AxumPanicGuard::enter();
    for _ in 0..8 {
        match catch_unwind(AssertUnwindSafe(move || drop(payload))) {
            Ok(()) => return,
            Err(next) => payload = next,
        }
    }
    std::mem::forget(payload);
}

pub fn run_in_panic_scope<R>(f: impl FnOnce() -> R) -> Result<R, ()> {
    install_axum_panic_hook();
    let _g = AxumPanicGuard::enter();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => Ok(v),
        Err(p) => {
            drop_payload_safely(p);
            Err(())
        }
    }
}

pin_project! {
    pub struct SanitizedAxumFuture<F> {
        #[pin]
        pub inner: Option<F>,
    }
}

impl<F> Future for SanitizedAxumFuture<F>
where
    F: Future<Output = Result<Response, Infallible>>,
{
    type Output = Response;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(inner_pin) = self.as_mut().project().inner.as_pin_mut() else {
            return Poll::Ready(axum_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal server error",
            ));
        };
        match run_in_panic_scope(|| inner_pin.poll(cx)) {
            Ok(Poll::Ready(Ok(res))) => {
                self.project().inner.set(None);
                Poll::Ready(res)
            }
            Ok(Poll::Ready(Err(e))) => match e {},
            Ok(Poll::Pending) => Poll::Pending,
            Err(()) => {
                let _ = run_in_panic_scope(|| {
                    self.as_mut().project().inner.set(None);
                });
                Poll::Ready(axum_json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error",
                ))
            }
        }
    }
}

#[derive(Default)]
pub struct BodyTracker(AtomicU8);

impl BodyTracker {
    pub fn mark_limit(&self) {
        let _ = self
            .0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
    }
    pub fn mark_timeout(&self) {
        let _ = self
            .0
            .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire);
    }
    pub fn state(&self) -> u8 {
        self.0.load(Ordering::Acquire)
    }
}

pin_project! {
    pub struct AxumTimedLimitedBody<B> {
        #[pin]
        pub inner: B,
        #[pin]
        pub sleep: Option<Sleep>,
        pub remaining: usize,
        pub tracker: Arc<BodyTracker>,
        pub terminated: bool,
    }
}

impl<B> HttpBody for AxumTimedLimitedBody<B>
where
    B: HttpBody,
    B::Data: Buf,
{
    type Data = B::Data;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.terminated {
            return Poll::Ready(None);
        }
        if let Some(s) = this.sleep.as_mut().as_pin_mut() {
            if s.poll(cx).is_ready() {
                this.sleep.set(None);
                *this.terminated = true;
                this.tracker.mark_timeout();
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timeout",
                ))));
            }
        }
        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let len = data.remaining();
                    if len > *this.remaining {
                        this.sleep.set(None);
                        *this.terminated = true;
                        this.tracker.mark_limit();
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "limit exceeded",
                        ))));
                    }
                    *this.remaining -= len;
                    if len > 0 {
                        this.sleep.set(None);
                    }
                } else {
                    this.sleep.set(None);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(_))) => {
                this.sleep.set(None);
                *this.terminated = true;
                Poll::Ready(Some(Err(io::Error::other("body io"))))
            }
            Poll::Ready(None) => {
                this.sleep.set(None);
                *this.terminated = true;
                Poll::Ready(None)
            }
            Poll::Pending => {
                if this.sleep.is_none() {
                    this.sleep.set(Some(sleep(BODY_READ_TIMEOUT)));
                }
                if let Some(s) = this.sleep.as_mut().as_pin_mut() {
                    if s.poll(cx).is_ready() {
                        this.sleep.set(None);
                        *this.terminated = true;
                        this.tracker.mark_timeout();
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timeout",
                        ))));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminated || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.terminated {
            SizeHint::with_exact(0)
        } else {
            let mut hint = self.inner.size_hint();
            let rem = self.remaining as u64;
            if hint.lower() > rem {
                hint.set_lower(rem);
            }
            if hint.upper().is_none_or(|u| u > rem) {
                hint.set_upper(rem);
            }
            hint
        }
    }
}

pin_project! {
    pub struct AxumPermitResponseBody {
        #[pin]
        inner: Option<Body>,
        #[pin]
        idle_sleep: Option<Sleep>,
        permit: Option<OwnedSemaphorePermit>,
        conn_signal: Option<Arc<axum_wire::ConnSignal>>,
        req_seq: Option<u64>,
        terminated: bool,
    }

    impl PinnedDrop for AxumPermitResponseBody {
        fn drop(mut this: Pin<&mut Self>) {
            this.as_mut().release();
        }
    }
}

impl AxumPermitResponseBody {
    pub fn new(
        inner: Body,
        permit: Option<OwnedSemaphorePermit>,
        conn_signal: Option<Arc<axum_wire::ConnSignal>>,
        req_seq: Option<u64>,
    ) -> Self {
        let empty = run_in_panic_scope(|| inner.is_end_stream()).unwrap_or(false);
        let (permit, conn_signal, req_seq) = if empty {
            drop(permit);
            if let (Some(s), Some(seq)) = (&conn_signal, req_seq) {
                s.complete_seq(seq);
            }
            (None, None, None)
        } else {
            (permit, conn_signal, req_seq)
        };
        Self {
            inner: Some(inner),
            idle_sleep: None,
            permit,
            conn_signal,
            req_seq,
            terminated: empty,
        }
    }

    fn release(self: Pin<&mut Self>) {
        let mut this = self.project();
        *this.terminated = true;
        this.idle_sleep.set(None);
        let _ = run_in_panic_scope(|| this.inner.set(None));
        let _ = this.permit.take();
        if let (Some(s), Some(seq)) = (this.conn_signal.take(), this.req_seq.take()) {
            s.complete_seq(seq);
        }
    }
}

impl HttpBody for AxumPermitResponseBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.terminated {
            return Poll::Ready(None);
        }
        let expired = {
            let mut this = self.as_mut().project();
            this.idle_sleep
                .as_mut()
                .as_pin_mut()
                .is_some_and(|s| s.poll(cx).is_ready())
        };
        if expired {
            self.release();
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stream idle",
            ))));
        }
        let res = {
            let mut this = self.as_mut().project();
            let Some(mut inner) = this.inner.as_mut().as_pin_mut() else {
                return Poll::Ready(None);
            };
            run_in_panic_scope(|| {
                if inner.is_end_stream() {
                    return (Poll::Ready(None), true);
                }
                let p = inner.as_mut().poll_frame(cx);
                let end = matches!(&p, Poll::Ready(Some(Ok(_)))) && inner.is_end_stream();
                (p, end)
            })
        };
        match res {
            Ok((Poll::Ready(Some(Ok(frame))), end)) => {
                if end {
                    self.release();
                } else {
                    self.as_mut().project().idle_sleep.set(None);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Ok((Poll::Ready(Some(Err(e))), _)) => {
                self.release();
                Poll::Ready(Some(Err(io::Error::other(e.to_string()))))
            }
            Ok((Poll::Ready(None), _)) => {
                self.release();
                Poll::Ready(None)
            }
            Ok((Poll::Pending, _)) => {
                let mut this = self.as_mut().project();
                if this.idle_sleep.is_none() {
                    this.idle_sleep.set(Some(sleep(STREAM_IDLE_TIMEOUT)));
                }
                if this
                    .idle_sleep
                    .as_mut()
                    .as_pin_mut()
                    .is_some_and(|s| s.poll(cx).is_ready())
                {
                    self.release();
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "stream idle",
                    ))));
                }
                Poll::Pending
            }
            Err(()) => {
                self.release();
                Poll::Ready(Some(Err(io::Error::other("body panic"))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminated || self.inner.as_ref().is_none_or(|b| b.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if self.terminated {
            SizeHint::with_exact(0)
        } else {
            self.inner
                .as_ref()
                .map_or_else(|| SizeHint::with_exact(0), HttpBody::size_hint)
        }
    }
}

pub fn axum_json_error(status: StatusCode, code: &str, msg: &str) -> Response {
    let body = serde_json::to_vec(&serde_json::json!({
        "error": { "code": code, "message": msg }
    }))
    .unwrap_or_else(|_| {
        br#"{"error":{"code":"internal_error","message":"internal server error"}}"#.to_vec()
    });
    let mut res = Response::new(Body::from(Bytes::from(body)));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    res
}

pub fn check_content_length_upfront(
    headers: &HeaderMap,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if headers.contains_key(header::TRANSFER_ENCODING)
        && headers.contains_key(header::CONTENT_LENGTH)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "bad_request",
            "conflicting framing headers",
        ));
    }
    let mut prev: Option<u64> = None;
    for val in headers.get_all(header::CONTENT_LENGTH) {
        let s = val
            .to_str()
            .map_err(|_| (StatusCode::BAD_REQUEST, "bad_request", "bad content-length"))?
            .trim();
        let n = s
            .parse::<u64>()
            .map_err(|_| (StatusCode::BAD_REQUEST, "bad_request", "bad content-length"))?;
        if prev.is_some_and(|p| p != n) {
            return Err((
                StatusCode::BAD_REQUEST,
                "bad_request",
                "conflicting content-length",
            ));
        }
        prev = Some(n);
    }
    if prev.is_some_and(|n| n > MAX_BODY_BYTES as u64) {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "request payload exceeds maximum allowed size",
        ));
    }
    Ok(())
}

fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn is_rfc6838_restricted_name(bytes: &[u8]) -> bool {
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    if bytes.len() > 127 || !first.is_ascii_alphanumeric() {
        return false;
    }
    rest.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
            )
    })
}

fn parse_quoted_string(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let rest = bytes.strip_prefix(b"\"")?;
    let mut out = Vec::with_capacity(rest.len());
    let mut i = 0;
    while i < rest.len() {
        match rest[i] {
            b'"' => return Some((out, &rest[i + 1..])),
            b'\\' => {
                i += 1;
                if i >= rest.len() {
                    return None;
                }
                let esc = rest[i];
                if !(esc == b'\t' || esc == b' ' || (0x21..=0x7E).contains(&esc) || esc >= 0x80) {
                    return None;
                }
                out.push(esc);
                i += 1;
            }
            b => {
                if !(b == b'\t'
                    || b == b' '
                    || b == 0x21
                    || (0x23..=0x5B).contains(&b)
                    || (0x5D..=0x7E).contains(&b)
                    || b >= 0x80)
                {
                    return None;
                }
                out.push(b);
                i += 1;
            }
        }
    }
    None
}

fn has_valid_json_ct(headers: &HeaderMap) -> bool {
    let mut vals = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(first) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    let raw = first.as_bytes().trim_ascii();
    let Some(slash) = raw.iter().position(|&b| b == b'/') else {
        return false;
    };
    let ty = &raw[..slash];
    if !is_rfc6838_restricted_name(ty) || !ty.eq_ignore_ascii_case(b"application") {
        return false;
    }
    let after = &raw[slash + 1..];
    let (sub, mut params) = match after
        .iter()
        .position(|&b| b == b';' || b == b' ' || b == b'\t')
    {
        Some(idx) => (&after[..idx], &after[idx..]),
        None => (after, &[][..]),
    };
    if !is_rfc6838_restricted_name(sub) {
        return false;
    }
    let is_json = if sub.eq_ignore_ascii_case(b"json") {
        true
    } else if let Some(plus) = sub.iter().rposition(|&b| b == b'+') {
        !sub[..plus].is_empty() && sub[plus + 1..].eq_ignore_ascii_case(b"json")
    } else {
        false
    };
    if !is_json {
        return false;
    }
    loop {
        params = params.trim_ascii();
        if params.is_empty() {
            break;
        }
        let Some(after_semi) = params.strip_prefix(b";") else {
            return false;
        };
        let after_semi = after_semi.trim_ascii();
        let Some(eq) = after_semi.iter().position(|&b| b == b'=') else {
            return false;
        };
        let pname = &after_semi[..eq];
        if pname.is_empty() || !pname.iter().all(|&b| is_tchar(b)) {
            return false;
        }
        let val_start = &after_semi[eq + 1..];
        if val_start.starts_with(b"\"") {
            let Some((v, rem)) = parse_quoted_string(val_start) else {
                return false;
            };
            if !rem.is_empty() && !matches!(rem[0], b';' | b' ' | b'\t') {
                return false;
            }
            if pname.eq_ignore_ascii_case(b"charset") && !v.eq_ignore_ascii_case(b"utf-8") {
                return false;
            }
            params = rem;
        } else {
            let end = val_start
                .iter()
                .position(|&b| b == b';' || b == b' ' || b == b'\t')
                .unwrap_or(val_start.len());
            let tval = &val_start[..end];
            if tval.is_empty() || !tval.iter().all(|&b| is_tchar(b)) {
                return false;
            }
            if pname.eq_ignore_ascii_case(b"charset") && !tval.eq_ignore_ascii_case(b"utf-8") {
                return false;
            }
            params = &val_start[end..];
        }
    }
    true
}

pub struct AxumValidJson<T>(pub T);

impl<T, S> FromRequest<S> for AxumValidJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        if !has_valid_json_ct(req.headers()) {
            return Err(axum_json_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "expected application/json content-type",
            ));
        }
        let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES)
            .await
            .map_err(|_| {
                axum_json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "request payload exceeds maximum allowed size",
                )
            })?;
        let val = serde_json::from_slice::<T>(&bytes).map_err(|e| {
            use serde_json::error::Category;
            match e.classify() {
                Category::Data => axum_json_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "unprocessable_entity",
                    "invalid JSON payload schema or field types",
                ),
                _ => axum_json_error(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    "malformed JSON payload",
                ),
            }
        })?;
        Ok(Self(val))
    }
}
