use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use bytes::Bytes;
use http::HeaderValue;
use http::Uri;
use http::request::Parts;
use serde::{Serialize, Serializer};

use crate::core::error::KastronError;

/// 唯一路由标识符，用于在鉴权、限额、审计与未来热发布快照之间关联同一路由契约。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteId(Arc<str>);

impl Serialize for RouteId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl RouteId {
    pub fn new(id: impl Into<Arc<str>>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for RouteId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for RouteId {
    fn from(value: &str) -> Self {
        Self(Arc::from(value))
    }
}

impl From<String> for RouteId {
    fn from(value: String) -> Self {
        Self(Arc::from(value))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RouteId {
    type Rejection = KastronError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| KastronError::internal("route metadata missing from request extensions"))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for RouteId {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Self>().cloned())
    }
}

/// 服务端在 Edge 入口生成的不可伪造请求追踪标识。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RequestId(Arc<str>);

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl RequestId {
    /// 生成进程内严格单调唯一且带时间熵前缀的请求标识，避免系统调用锁竞争。
    pub fn generate() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

        let seed = *SEED.get_or_init(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x517c_c1b7_2722_0a95)
        });
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        Self(Arc::from(format!("req_{seed:016x}{seq:016x}")))
    }

    pub fn from_custom(id: impl Into<Arc<str>>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn to_header_value(&self) -> HeaderValue {
        HeaderValue::from_str(&self.0)
            .unwrap_or_else(|_| HeaderValue::from_static("req_invalid_header_chars"))
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RequestId {
    type Rejection = KastronError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| KastronError::internal("request id missing from request extensions"))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for RequestId {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Self>().cloned())
    }
}

/// 由 [`crate::http::server::KastronServer`] 在 TCP accept 边界注入的不可伪造对端地址。
///
/// 仅能由传输层直接从内核套接字读取并写入请求 `Extensions`，用于限流分桶与来源 IP 封禁，
/// 避免直接信赖客户端可控请求头。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientPeerAddr(pub SocketAddr);

impl ClientPeerAddr {
    #[inline]
    pub fn ip(&self) -> IpAddr {
        self.0.ip()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientPeerAddr {
    type Rejection = KastronError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .copied()
            .ok_or_else(|| KastronError::internal("client peer address missing from request"))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for ClientPeerAddr {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Self>().copied())
    }
}

/// 在 HTTP 解析边界触碰或截断 URI 之前留存的原始请求目标（path + query 原始字节）。
///
/// Webhook 验签协议常对原始 query 顺序和百分号大小写计算摘要，
/// 因此必须原样保留网络层收到的字节序列，严禁解析后再重编码。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawRequestTarget {
    raw: Bytes,
    query_offset: Option<usize>,
}

impl RawRequestTarget {
    pub fn from_uri(uri: &Uri) -> Self {
        let raw_str = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or_else(|| uri.path());
        Self::from_raw_str(raw_str)
    }

    pub fn from_raw_str(raw_str: &str) -> Self {
        Self::from_raw_bytes(Bytes::copy_from_slice(raw_str.as_bytes()))
    }

    pub(crate) fn from_raw_bytes(raw: Bytes) -> Self {
        let query_offset = raw.iter().position(|&b| b == b'?');
        Self { raw, query_offset }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.raw).unwrap_or("")
    }

    pub fn raw_path(&self) -> &str {
        std::str::from_utf8(self.raw_path_bytes()).unwrap_or_default()
    }

    pub fn raw_query(&self) -> Option<&str> {
        self.raw_query_bytes()
            .and_then(|q| std::str::from_utf8(q).ok())
    }

    pub(crate) fn raw_path_bytes(&self) -> &[u8] {
        match self.query_offset {
            Some(idx) => &self.raw[..idx],
            None => &self.raw,
        }
    }

    pub(crate) fn raw_query_bytes(&self) -> Option<&[u8]> {
        self.query_offset.map(|idx| &self.raw[idx + 1..])
    }
}

impl fmt::Display for RawRequestTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RawRequestTarget {
    type Rejection = KastronError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().cloned().ok_or_else(|| {
            KastronError::internal("raw request target missing from request extensions")
        })
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for RawRequestTarget {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts.extensions.get::<Self>().cloned())
    }
}

/// 只读运行期请求与连接终态观测快照。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestOutcomeStats {
    pub completed: u64,
    pub limit_exceeded: u64,
    pub cancelled: u64,
    pub connection_errors: u64,
}

#[derive(Default)]
pub(crate) struct RuntimeTelemetry {
    completed: AtomicU64,
    limit_exceeded: AtomicU64,
    cancelled: AtomicU64,
    connection_errors: AtomicU64,
}

impl RuntimeTelemetry {
    pub(crate) fn record_completed(&self) {
        self.completed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_limit_exceeded(&self) {
        self.limit_exceeded.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_cancelled(&self) {
        self.cancelled.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_connection_error(&self) {
        self.connection_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> RequestOutcomeStats {
        RequestOutcomeStats {
            completed: self.completed.load(Ordering::Relaxed),
            limit_exceeded: self.limit_exceeded.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            connection_errors: self.connection_errors.load(Ordering::Relaxed),
        }
    }
}

const OUTCOME_UNSET: u8 = 0;
const OUTCOME_COMPLETED: u8 = 1;
const OUTCOME_LIMIT_EXCEEDED: u8 = 2;
const OUTCOME_CANCELLED: u8 = 3;

/// 跨 Future 与响应体生命周期的精确单次请求终态记录器。
///
/// 若请求在响应生成前或流传输中被外部断连 Drop，Drop 钩子会自动归类为 `cancelled`。
/// 支持同时写入共享服务端统计与可选单快照统计，使热发布跨版本不丢失累计统计。
pub(crate) struct RequestOutcomeTracker {
    telemetry: Arc<RuntimeTelemetry>,
    secondary_telemetry: Option<Arc<RuntimeTelemetry>>,
    state: AtomicU8,
}

impl RequestOutcomeTracker {
    pub(crate) fn new(
        telemetry: Arc<RuntimeTelemetry>,
        secondary_telemetry: Option<Arc<RuntimeTelemetry>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            telemetry,
            secondary_telemetry,
            state: AtomicU8::new(OUTCOME_UNSET),
        })
    }

    pub(crate) fn finish_completed(&self) {
        if self
            .state
            .compare_exchange(
                OUTCOME_UNSET,
                OUTCOME_COMPLETED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.telemetry.record_completed();
            if let Some(sec) = &self.secondary_telemetry {
                sec.record_completed();
            }
        }
    }

    pub(crate) fn finish_limit_exceeded(&self) {
        if self
            .state
            .compare_exchange(
                OUTCOME_UNSET,
                OUTCOME_LIMIT_EXCEEDED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.telemetry.record_limit_exceeded();
            if let Some(sec) = &self.secondary_telemetry {
                sec.record_limit_exceeded();
            }
        }
    }

    pub(crate) fn finish_cancelled(&self) {
        if self
            .state
            .compare_exchange(
                OUTCOME_UNSET,
                OUTCOME_CANCELLED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.telemetry.record_cancelled();
            if let Some(sec) = &self.secondary_telemetry {
                sec.record_cancelled();
            }
        }
    }
}

impl Drop for RequestOutcomeTracker {
    fn drop(&mut self) {
        if *self.state.get_mut() == OUTCOME_UNSET {
            *self.state.get_mut() = OUTCOME_CANCELLED;
            self.telemetry.record_cancelled();
            if let Some(sec) = &self.secondary_telemetry {
                sec.record_cancelled();
            }
        }
    }
}
