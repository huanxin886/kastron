#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]

pub mod extra_fixtures;
pub mod fixtures;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use kastron::{KastronApp, KastronServer};
use kastron_plugin_wasm::{
    HostHttpRequest, HostHttpResponse, HostIoError, HostIoFuture, HostIoProvider, StaticDnsResolver,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, mpsc, oneshot};

pub use extra_fixtures::{
    aliased_http_call_headers_component, aliased_response_headers_component, now_unix_ms_component,
    oversized_plugin_error_component, stateful_barrier_component,
    stateful_mem_global_table_component, table_bomb_component,
};
pub use fixtures::{
    conditional_trap_component, echo_inspect_component, host_http_call_component,
    host_kv_get_component, infinite_loop_component, memory_bomb_component,
    stateful_counter_component, static_status_component,
};

const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);

pub fn test_public_dns(hosts: &[&str]) -> Arc<StaticDnsResolver> {
    let mut resolver = StaticDnsResolver::new();
    for &h in hosts {
        resolver.insert(h, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }
    Arc::new(resolver)
}

struct DropFlagGuard(Arc<AtomicBool>);

impl Drop for DropFlagGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// 永久阻塞直到 Future 被取消（Drop）的宿主 I/O 提供者，用于实证 TCP 客户端断连即时回收。
pub struct BlockingCancellableHostProvider {
    pub http_entered: Arc<AtomicUsize>,
    pub http_dropped: Arc<AtomicBool>,
    pub kv_entered: Arc<AtomicUsize>,
    pub kv_dropped: Arc<AtomicBool>,
}

impl BlockingCancellableHostProvider {
    pub fn new() -> Self {
        Self {
            http_entered: Arc::new(AtomicUsize::new(0)),
            http_dropped: Arc::new(AtomicBool::new(false)),
            kv_entered: Arc::new(AtomicUsize::new(0)),
            kv_dropped: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl HostIoProvider for BlockingCancellableHostProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let entered = Arc::clone(&self.kv_entered);
        let dropped = Arc::clone(&self.kv_dropped);
        Box::pin(async move {
            let _guard = DropFlagGuard(dropped);
            entered.fetch_add(1, Ordering::AcqRel);
            std::future::pending::<Result<Option<Bytes>, HostIoError>>().await
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        let entered = Arc::clone(&self.http_entered);
        let dropped = Arc::clone(&self.http_dropped);
        Box::pin(async move {
            let _guard = DropFlagGuard(dropped);
            entered.fetch_add(1, Ordering::AcqRel);
            std::future::pending::<Result<HostHttpResponse, HostIoError>>().await
        })
    }
}

/// 确定性通道门控 KV 提供者：每次进入 `kv_get` 向测试发送一个专属 `oneshot::Sender`，
/// 彻底消除 `Notify::notify_waiters()` 丢失唤醒的竞态。
pub struct ChannelGatedKvProvider {
    tx: mpsc::UnboundedSender<oneshot::Sender<Bytes>>,
}

impl ChannelGatedKvProvider {
    pub fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<oneshot::Sender<Bytes>>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(Self { tx }), rx)
    }
}

impl HostIoProvider for ChannelGatedKvProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let tx = self.tx.clone();
        Box::pin(async move {
            let (release_tx, release_rx) = oneshot::channel::<Bytes>();
            let _ = tx.send(release_tx);
            let value = release_rx.await.map_err(|_| HostIoError::Cancelled)?;
            if value.len() > max_value_bytes {
                return Err(HostIoError::QuotaExceeded(
                    "value exceeds limit".to_string(),
                ));
            }
            Ok(Some(value))
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async { Err(HostIoError::UpstreamFailed("unused".to_string())) })
    }
}

/// RAII 门控释放守卫：即便断言 panic 也必然唤醒阻塞中的 `spawn_blocking` 线程，防止 Tokio runtime 析构挂死。
pub struct GateReleaseGuard(pub Arc<(Mutex<(bool, bool)>, Condvar)>);

impl Drop for GateReleaseGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        if let Ok(mut st) = lock.lock() {
            st.1 = true;
            cvar.notify_all();
        }
    }
}

pub struct CountingHttpProvider {
    pub calls: AtomicUsize,
}

impl HostIoProvider for CountingHttpProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        Box::pin(async { Ok(None) })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        let idx = self.calls.fetch_add(1, Ordering::AcqRel) + 1;
        Box::pin(async move {
            Ok(HostHttpResponse {
                status: 200,
                headers: vec![("content-type".to_string(), "text/plain".to_string())],
                body: Bytes::from(format!("upstream-{idx}")),
            })
        })
    }
}

pub struct BarrierKvProvider {
    pub barrier: Arc<Barrier>,
    pub concurrent_peak: Arc<AtomicUsize>,
    pub current: Arc<AtomicUsize>,
}

impl HostIoProvider for BarrierKvProvider {
    fn kv_get<'a>(
        &'a self,
        _key: &'a str,
        _max_value_bytes: usize,
    ) -> HostIoFuture<'a, Option<Bytes>> {
        let barrier = Arc::clone(&self.barrier);
        let peak = Arc::clone(&self.concurrent_peak);
        let current = Arc::clone(&self.current);
        Box::pin(async move {
            let now = current.fetch_add(1, Ordering::AcqRel) + 1;
            peak.fetch_max(now, Ordering::AcqRel);
            barrier.wait().await;
            current.fetch_sub(1, Ordering::AcqRel);
            Ok(Some(Bytes::from_static(b"ok")))
        })
    }

    fn http_call(&self, _req: HostHttpRequest) -> HostIoFuture<'_, HostHttpResponse> {
        Box::pin(async { Err(HostIoError::UpstreamFailed("unused".to_string())) })
    }
}

/// 在超时窗口内轮询直到条件满足。
pub async fn wait_until<F>(timeout: Duration, mut predicate: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 无 `tokio/io-util` 依赖的原生 `TcpStream` 全量写入辅助。
pub async fn write_all_tcp(stream: &TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        stream.writable().await?;
        match stream.try_write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "tcp write zero bytes",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// 无 `tokio/io-util` 依赖的原生 `TcpStream` 读至 EOF 辅助。
pub async fn read_to_end_tcp(stream: &TcpStream) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        stream.readable().await?;
        match stream.try_read(&mut chunk) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
}

/// 真实本地回环 TCP 上的 `KastronServer` 测试句柄。
pub struct RunningTcpServer {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<io::Result<()>>,
}

impl RunningTcpServer {
    pub async fn spawn(app: KastronApp) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral tcp listener");
        let addr = listener.local_addr().expect("read local tcp addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            KastronServer::new(listener, app)
                .drain_timeout(Duration::from_secs(2))
                .run_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            handle,
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(4), self.handle)
            .await
            .expect("tcp server shutdown timeout")
            .expect("tcp server task join");
        assert!(res.is_ok(), "tcp server exited with error: {res:?}");
    }
}

/// 真实本地回环 TCP 上的热发布 `KastronServer::new_reloadable` 测试句柄。
#[cfg(feature = "reload")]
pub struct RunningReloadableTcpServer {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<io::Result<()>>,
}

#[cfg(feature = "reload")]
impl RunningReloadableTcpServer {
    pub async fn spawn(publisher: &kastron::SnapshotPublisher) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral reloadable listener");
        let addr = listener.local_addr().expect("read local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let service = publisher.service();
        let handle = tokio::spawn(async move {
            KastronServer::new_reloadable(listener, service)
                .drain_timeout(Duration::from_secs(2))
                .run_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            handle,
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(4), self.handle)
            .await
            .expect("reloadable server shutdown timeout")
            .expect("reloadable server task join");
        assert!(res.is_ok(), "reloadable server exited with error: {res:?}");
    }
}

/// 原始 HTTP/1.1 响应解析结果（保留多值头以便断言唯一性）。
#[derive(Debug)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == needle)
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| *k == needle)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "invalid json body (status={}): {err}; raw={}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

pub async fn send_http(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResponse {
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("\r\n");

    let mut req_bytes = raw.into_bytes();
    req_bytes.extend_from_slice(body);
    let is_head = method.eq_ignore_ascii_case("HEAD");
    exchange_raw_http(addr, &req_bytes, is_head, HTTP_IO_TIMEOUT).await
}

pub async fn send_raw_http_bytes(addr: SocketAddr, req_bytes: &[u8]) -> RawHttpResponse {
    exchange_raw_http(addr, req_bytes, false, HTTP_IO_TIMEOUT).await
}

async fn exchange_raw_http(
    addr: SocketAddr,
    req_bytes: &[u8],
    is_head: bool,
    timeout: Duration,
) -> RawHttpResponse {
    tokio::time::timeout(timeout, async move {
        let stream = TcpStream::connect(addr)
            .await
            .expect("connect to local kastron tcp server");
        let _ = write_all_tcp(&stream, req_bytes).await;
        let buf = read_to_end_tcp(&stream)
            .await
            .expect("read raw http response");
        parse_http_response(&buf, is_head)
    })
    .await
    .expect("http request/response exceeded test io timeout")
}

fn parse_http_response(raw: &[u8], is_head: bool) -> RawHttpResponse {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing http header separator in response: {}",
                String::from_utf8_lossy(raw)
            )
        });
    let head = std::str::from_utf8(&raw[..sep]).expect("utf8 http response head");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("http status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code token")
        .parse::<u16>()
        .expect("numeric status code");

    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line
            .split_once(':')
            .unwrap_or_else(|| panic!("malformed http header line: {line}"));
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }

    let raw_body = &raw[sep + 4..];
    let body = if is_head || status == 204 || status == 205 || status == 304 {
        raw_body.to_vec()
    } else if headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body_strict(raw_body)
    } else {
        if let Some((_, len_str)) = headers.iter().find(|(k, _)| k == "content-length") {
            let expected: usize = len_str
                .parse()
                .unwrap_or_else(|_| panic!("invalid content-length header: {len_str}"));
            assert_eq!(
                raw_body.len(),
                expected,
                "mismatched http response content-length (status={status})"
            );
        }
        raw_body.to_vec()
    };

    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked_body_strict(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = 0usize;
    loop {
        let crlf_rel = raw[idx..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or_else(|| panic!("truncated chunked size line at offset {idx}"));
        let size_line =
            std::str::from_utf8(&raw[idx..idx + crlf_rel]).expect("utf8 chunk size line");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .unwrap_or_else(|_| panic!("invalid hex chunk size: `{size_hex}`"));
        idx += crlf_rel + 2;
        if chunk_len == 0 {
            return out;
        }
        let end = idx.checked_add(chunk_len).expect("chunk length overflow");
        out.extend_from_slice(&raw[idx..end]);
        idx = end + 2;
    }
}
