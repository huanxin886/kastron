#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use kastron::{KastronApp, KastronServer};
use kastron_plugin_ipc::{
    InvokeRequest, InvokeResponse, PluginBinarySpec, PluginConfig, PrivilegeMode, ProtocolBudgets,
    RequestContext, ResourcePolicy, SidecarHandler, SupervisorConfig, compute_file_sha256,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// 供外部低权限侧车接入测试使用的最小 200 OK 处理器。
pub struct MinimalOkHandler;

impl SidecarHandler for MinimalOkHandler {
    fn handle(
        &self,
        _ctx: RequestContext,
        req: InvokeRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = InvokeResponse> + Send + '_>> {
        Box::pin(async move { InvokeResponse::plain(req.request_id, 200, "ok") })
    }
}

/// 构造 `ExternalLowPrivilegeSid` 模式测试配置。
pub fn make_external_plugin_config(
    plugin_id: &str,
    allowed_sid: String,
    working_dir: &Path,
) -> PluginConfig {
    PluginConfig {
        plugin_id: plugin_id.to_string(),
        binary: echo_sidecar_binary_spec(),
        privilege: PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid },
        resources: ResourcePolicy::new(working_dir),
        budgets: ProtocolBudgets::default(),
        supervisor: SupervisorConfig {
            heartbeat_interval: Duration::from_millis(150),
            heartbeat_timeout: Duration::from_millis(600),
            restart_backoff_initial: Duration::from_millis(50),
            restart_backoff_max: Duration::from_millis(100),
            shutdown_grace: Duration::from_millis(400),
            ..SupervisorConfig::default()
        },
    }
}

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 定位当前构建产物目录下的真实 `echo_sidecar.exe` 可执行文件。
///
/// 兼容 Cargo 1.85（`<target>/<profile>/deps/<test>.exe`）与 Cargo 1.100+
/// （`<target>/<profile>/build/<crate>/<hash>/out/<test>.exe`）两种目录布局，
/// 沿当前测试可执行文件的祖先目录向上查找对应的 `<profile>/examples/echo_sidecar.exe`。
pub fn echo_sidecar_exe() -> PathBuf {
    let current = std::env::current_exe().expect("locate current test executable");
    if let Some(found) = current
        .parent()
        .into_iter()
        .flat_map(Path::ancestors)
        .map(|dir| dir.join("examples").join("echo_sidecar.exe"))
        .find(|candidate| candidate.is_file())
    {
        return found;
    }
    panic!(
        "echo_sidecar example binary not found in any ancestor examples/ of {}; run `cargo test -p kastron-plugin-ipc --all-features` or `cargo build -p kastron-plugin-ipc --example echo_sidecar`",
        current.display()
    );
}

/// 构造带真实 SHA-256 摘要校验的 `echo_sidecar.exe` 二进制策略。
pub fn echo_sidecar_binary_spec() -> PluginBinarySpec {
    let exe = echo_sidecar_exe();
    let sha256 = compute_file_sha256(&exe).expect("compute echo_sidecar sha256");
    PluginBinarySpec::new(exe).with_expected_sha256(sha256)
}

/// 构造默认受管低权限 `echo_sidecar` 插件配置（可按具体测试覆盖预算与监督器参数）。
pub fn make_echo_plugin_config(plugin_id: &str, working_dir: &Path) -> PluginConfig {
    PluginConfig {
        plugin_id: plugin_id.to_string(),
        binary: echo_sidecar_binary_spec(),
        privilege: PrivilegeMode::RestrictedCurrentUser,
        resources: ResourcePolicy::new(working_dir),
        budgets: ProtocolBudgets::default(),
        supervisor: SupervisorConfig {
            heartbeat_interval: Duration::from_millis(200),
            heartbeat_timeout: Duration::from_millis(800),
            restart_backoff_initial: Duration::from_millis(100),
            restart_backoff_max: Duration::from_millis(800),
            shutdown_grace: Duration::from_millis(800),
            ..SupervisorConfig::default()
        },
    }
}

/// 测试专属临时工作目录守卫，析构时自动尽力清理目录内容。
pub struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    pub fn new(label: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kastron-ipc-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test workdir");
        Self { path: dir }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// 在超时窗口内轮询等待受限工作目录中的标记文件出现并读取其去空白文本内容。
pub async fn wait_for_marker_file(path: &Path, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// 在超时窗口内轮询直到指定条件满足。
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
        tokio::time::sleep(Duration::from_millis(25)).await;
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

/// 原始 HTTP/1.1 响应解析结果（完整保留多值响应头，绝不覆盖重复头名）。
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

/// 通过真实 TCP 连接发送单个定长 HTTP/1.1 请求（`Connection: close`）并在硬超时内完整解析响应。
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
    exchange_raw_http(addr, &req_bytes, HTTP_IO_TIMEOUT).await
}

/// 通过真实 TCP 连接发送 HTTP/1.1 `Transfer-Encoding: chunked` 请求并完整解析响应。
pub async fn send_http_chunked(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    chunks: &[&[u8]],
) -> RawHttpResponse {
    let mut raw = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n"
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");

    let mut req_bytes = raw.into_bytes();
    for chunk in chunks {
        if !chunk.is_empty() {
            req_bytes.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            req_bytes.extend_from_slice(chunk);
            req_bytes.extend_from_slice(b"\r\n");
        }
    }
    req_bytes.extend_from_slice(b"0\r\n\r\n");
    exchange_raw_http(addr, &req_bytes, HTTP_IO_TIMEOUT).await
}

async fn exchange_raw_http(
    addr: SocketAddr,
    req_bytes: &[u8],
    timeout: Duration,
) -> RawHttpResponse {
    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to local kastron tcp server");
        // 当服务端提前返回 413 并关闭连接时写半部可能触发 BrokenPipe/ConnectionReset，
        // 仍须继续读出服务端返回的完整 HTTP 错误响应，避免误判。
        let _ = stream.write_all(req_bytes).await;
        let _ = stream.flush().await;

        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .await
            .expect("read raw http response");

        parse_http_response(&buf)
    })
    .await
    .expect("http request/response exceeded test io timeout")
}

fn parse_http_response(raw: &[u8]) -> RawHttpResponse {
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
    let is_chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        decode_chunked_body_strict(raw_body)
    } else {
        if let Some((_, len_str)) = headers.iter().find(|(k, _)| k == "content-length") {
            let expected: usize = len_str
                .parse()
                .unwrap_or_else(|_| panic!("invalid content-length header: {len_str}"));
            assert_eq!(
                raw_body.len(),
                expected,
                "truncated or mismatched http response body (status={status})"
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
            assert!(
                raw[idx..].starts_with(b"\r\n") || raw[idx..].windows(4).any(|w| w == b"\r\n\r\n"),
                "missing final CRLF terminator after zero-length chunk"
            );
            return out;
        }
        let end = idx.checked_add(chunk_len).expect("chunk length overflow");
        assert!(
            end + 2 <= raw.len() && &raw[end..end + 2] == b"\r\n",
            "truncated chunk payload or missing trailing CRLF at offset {idx}"
        );
        out.extend_from_slice(&raw[idx..end]);
        idx = end + 2;
    }
}
