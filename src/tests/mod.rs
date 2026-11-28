#[cfg(feature = "reload")]
mod audit;
#[cfg(feature = "auth")]
mod auth;
mod core;
#[cfg(feature = "logging")]
mod logging;
#[cfg(feature = "reload")]
mod module;
#[cfg(feature = "openapi")]
mod openapi;
#[cfg(feature = "reload")]
mod reload;
mod schema;

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use serde_json::{Value, json};

use crate::ApiOk;

pub(super) async fn dummy_ok() -> ApiOk<Value> {
    ApiOk::new(json!({ "ok": true }))
}

/// 构造默认携带合法 `Host: localhost` 的 HTTP/1.1 测试请求 Builder。
pub(super) fn req_builder() -> http::request::Builder {
    http::Request::builder().header(header::HOST, "localhost")
}

/// 一旦被轮询读取就会翻转原子标记的探针请求体，用于证明鉴权拒绝时零字节触碰 Body。
pub(super) struct SpyBody {
    pub(super) polled: Arc<AtomicBool>,
    pub(super) payload: Option<Bytes>,
}

impl HttpBody for SpyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.polled.store(true, Ordering::SeqCst);
        match self.payload.take() {
            Some(bytes) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            None => Poll::Ready(None),
        }
    }
}

/// 发送首帧后无限挂起的慢速分块请求体，用于测试帧间读空闲超时（`408`）。
pub(super) struct StalledSecondFrameBody {
    pub(super) sent_first: bool,
}

impl HttpBody for StalledSecondFrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.sent_first {
            self.sent_first = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"{\"partial\":")))));
        }
        Poll::Pending
    }
}

/// 多分块未知长度（无 `Content-Length`）请求体，模拟 `Transfer-Encoding: chunked` 流。
pub(super) struct ChunkedSimBody {
    chunks: std::vec::IntoIter<Bytes>,
}

impl ChunkedSimBody {
    pub(super) fn from_slices(slices: &[&'static [u8]]) -> Self {
        let chunks: Vec<Bytes> = slices.iter().map(|s| Bytes::from_static(s)).collect();
        Self {
            chunks: chunks.into_iter(),
        }
    }
}

impl HttpBody for ChunkedSimBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.chunks.next() {
            Some(chunk) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            None => Poll::Ready(None),
        }
    }
}

pub(super) async fn read_json_response<B>(
    res: http::Response<B>,
) -> (StatusCode, http::HeaderMap, Value)
where
    B: HttpBody<Data = Bytes>,
    B::Error: std::fmt::Debug,
{
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "expected valid JSON response body, got {:?}: {e}",
                String::from_utf8_lossy(&bytes)
            )
        })
    };
    (status, headers, val)
}
