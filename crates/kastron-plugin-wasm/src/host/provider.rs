use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::RwLock;

use crate::host::network::ValidatedHttpTarget;

/// 宿主侧异步 I/O 统一返回 Future 类型（对象安全，支持 `Arc<dyn HostIoProvider>`）。
pub type HostIoFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, HostIoError>> + Send + 'a>>;

/// 插件发起的受控宿主出站 HTTP 请求。
///
/// `target` 携带经主机白名单、DNS 解析与 IP 策略校验后的目标地址集合与重定向策略；
/// `max_response_bytes` 指定 Provider 在读取上游响应体时必须执行的硬字节上限。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostHttpRequest {
    pub method: String,
    pub url: String,
    pub target: ValidatedHttpTarget,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub max_response_bytes: usize,
}

/// 宿主返回的受控出站 HTTP 响应。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

/// 宿主 I/O 能力返回的脱敏错误分类，1:1 映射至 WIT `host-error`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostIoError {
    PermissionDenied(String),
    QuotaExceeded(String),
    InvalidArgument(String),
    Timeout,
    Cancelled,
    UpstreamFailed(String),
}

/// 受控宿主外部 I/O 能力提供者（KV 读取与受限 HTTP 调用）。
///
/// 实现契约：
/// 1. `kv_get` 与 `http_call` 方法本身不得执行阻塞锁或阻塞 I/O，所有可能等待的操作必须位于返回的异步 Future 内；
/// 2. 读取响应体或克隆值前必须严格遵守 `max_value_bytes` / `req.max_response_bytes` 上限；
/// 3. Future 被 Drop 时必须立即中止底层挂起操作，确保取消信号与截止时间可即时回收宿主资源。
pub trait HostIoProvider: Send + Sync + 'static {
    fn kv_get<'a>(
        &'a self,
        key: &'a str,
        max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>>;

    fn http_call(&self, req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse>;
}

/// 默认无操作宿主 I/O 提供者：KV 读取始终返回 `None`，HTTP 出站调用返回未配置错误。
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopHostIoProvider;

impl HostIoProvider for NoopHostIoProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        Box::pin(async { Ok(None) })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async {
            Err(HostIoError::UpstreamFailed(
                "host http provider is not configured".to_string(),
            ))
        })
    }
}

/// 非阻塞异步内存 KV 宿主提供者（基于 `tokio::sync::RwLock`，绝不在方法调用期同步阻塞）。
#[derive(Clone, Debug, Default)]
pub struct InMemoryKvHostProvider {
    entries: Arc<RwLock<BTreeMap<String, Bytes>>>,
}

impl InMemoryKvHostProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<Bytes>,
    {
        let map = pairs
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        Self {
            entries: Arc::new(RwLock::new(map)),
        }
    }

    pub async fn insert(&self, key: impl Into<String>, value: impl Into<Bytes>) {
        let mut guard = self.entries.write().await;
        guard.insert(key.into(), value.into());
    }

    pub async fn remove(&self, key: &str) -> Option<Bytes> {
        let mut guard = self.entries.write().await;
        guard.remove(key)
    }
}

impl HostIoProvider for InMemoryKvHostProvider {
    fn kv_get<'a>(
        &'a self,
        key: &'a str,
        max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let entries = Arc::clone(&self.entries);
        Box::pin(async move {
            let guard = entries.read().await;
            let Some(value) = guard.get(key) else {
                return Ok(None);
            };
            if value.len() > max_value_bytes {
                return Err(HostIoError::QuotaExceeded(
                    "kv value exceeds remaining host allocation budget".to_string(),
                ));
            }
            Ok(Some(value.clone()))
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async {
            Err(HostIoError::UpstreamFailed(
                "host http provider is not configured".to_string(),
            ))
        })
    }
}
