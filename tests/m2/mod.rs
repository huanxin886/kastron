//! Kastron M2 集成测试共享辅助设施（真实 TCP 热发布服务、确定性流/分块解析、屏障审计与轨迹模块）。

use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body::{Body as HttpBody, Frame};
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::common::{TickStreamBody, find_subslice};
use kastron::{
    AccessPolicy, ApiOk, AuditError, AuditEvent, AuditFuture, AuditSink, DrainReport,
    InMemoryAuditSink, KastronApp, KastronAppBuilder, KastronError, KastronModule, KastronServer,
    ModuleContext, ModuleFuture, RouteSpec, ServiceKey, SnapshotPublisher,
};

pub mod audit_and_lifecycle;
pub mod hot_reload;
pub mod polish_regressions;
pub mod tcp_hardening;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// 真实 TCP 托管的 `ReloadableKastronService` 测试封装。
pub struct RunningReloadableServer {
    pub addr: SocketAddr,
    pub publisher: Arc<SnapshotPublisher>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<io::Result<()>>,
}

impl RunningReloadableServer {
    pub async fn spawn(publisher: Arc<SnapshotPublisher>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral loopback listener");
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
            publisher,
            shutdown_tx: Some(shutdown_tx),
            handle,
        }
    }

    /// 仅触发 TCP 服务器优雅停机并返回服务端退出结果，不触发 `publisher.shutdown()`。
    pub async fn shutdown_server_only(mut self) -> io::Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        tokio::time::timeout(Duration::from_secs(4), self.handle)
            .await
            .expect("reloadable server shutdown timeout")
            .expect("reloadable server task join")
    }

    /// 先优雅停机 TCP 连接，再关闭发布器并返回活跃快照排空报告。
    pub async fn shutdown(mut self) -> DrainReport {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(4), self.handle)
            .await
            .expect("reloadable server shutdown timeout")
            .expect("reloadable server task join");
        assert!(res.is_ok(), "reloadable server exited with error: {res:?}");
        self.publisher.shutdown().await
    }
}

/// 测试用临时文件目录守卫，离开作用域自动清理，避免跨用例污染磁盘。
pub struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    pub fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kastron_m2_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// 通道驱动的确定性流式响应体，用于由测试精确控制每帧产出时机与自然 EOF。
pub struct ChannelStreamBody {
    rx: mpsc::Receiver<Bytes>,
}

impl ChannelStreamBody {
    pub fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self { rx }
    }
}

impl HttpBody for ChannelStreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// HTTP/1.1 chunked 响应体的严格解析结果，用于区分正常终帧与强取消/断连截断。
#[derive(Debug, PartialEq, Eq)]
pub enum ChunkedBodyStatus {
    /// 收到完整 `0\r\n\r\n` 终帧且无多余残留字节。
    Complete(Vec<u8>),
    /// 收到合法的前缀分块，但在终帧 `0\r\n\r\n` 之前即中止。
    Truncated { decoded: Vec<u8> },
    /// 分块语法损坏或终帧之后存在非法尾随字节。
    Malformed(String),
}

/// 严格解析 HTTP/1.1 chunked 编码字节流，绝不把截断或非法尾随字节误判为完整结束。
pub fn parse_chunked_body_status(raw: &[u8]) -> ChunkedBodyStatus {
    let mut pos = 0usize;
    let mut decoded = Vec::new();
    loop {
        if pos == raw.len() {
            return ChunkedBodyStatus::Truncated { decoded };
        }
        let Some(rel_crlf) = find_subslice(&raw[pos..], b"\r\n") else {
            return ChunkedBodyStatus::Truncated { decoded };
        };
        let size_line = match std::str::from_utf8(&raw[pos..pos + rel_crlf]) {
            Ok(s) => s,
            Err(_) => return ChunkedBodyStatus::Malformed("non-UTF8 chunk size line".to_owned()),
        };
        let hex_str = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = match usize::from_str_radix(hex_str, 16) {
            Ok(len) => len,
            Err(_) => {
                return ChunkedBodyStatus::Malformed(format!(
                    "invalid chunk hex size: {hex_str:?}"
                ));
            }
        };
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            if raw[pos..] == *b"\r\n" {
                return ChunkedBodyStatus::Complete(decoded);
            }
            if raw[pos..].is_empty() || raw[pos..] == *b"\r" {
                return ChunkedBodyStatus::Truncated { decoded };
            }
            if let Some(trailer_end) = find_subslice(&raw[pos..], b"\r\n\r\n") {
                if pos + trailer_end + 4 == raw.len() {
                    return ChunkedBodyStatus::Complete(decoded);
                }
                return ChunkedBodyStatus::Malformed(
                    "unexpected trailing bytes after chunked trailer terminator".to_owned(),
                );
            }
            return ChunkedBodyStatus::Truncated { decoded };
        }

        if raw.len() < pos + chunk_len {
            decoded.extend_from_slice(&raw[pos..]);
            return ChunkedBodyStatus::Truncated { decoded };
        }
        decoded.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;

        if raw.len() < pos + 2 {
            return ChunkedBodyStatus::Truncated { decoded };
        }
        if &raw[pos..pos + 2] != b"\r\n" {
            return ChunkedBodyStatus::Malformed("missing CRLF after chunk payload".to_owned());
        }
        pos += 2;
    }
}

struct BarrierGate {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    fail_after_release: Option<String>,
}

/// 可用屏障精确固定审计写阻塞时点的内存审计存储，替代脆弱的 `sleep` 竞态猜测。
#[derive(Clone, Default)]
pub struct BarrierAuditSink {
    inner: Arc<InMemoryAuditSink>,
    gates: Arc<Mutex<VecDeque<BarrierGate>>>,
}

impl BarrierAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记下一次 `append` 命中屏障：返回 `(entered, release)`，调用方在收到 `entered`
    /// 通知时可确定审计写入已持有序列器写锁并停在落盘点。
    pub fn arm_next_barrier(&self, fail_after_release: Option<&str>) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.gates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push_back(BarrierGate {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
                fail_after_release: fail_after_release.map(str::to_owned),
            });
        (entered, release)
    }

    #[cfg(feature = "auth")]
    pub fn inject_next_failure(&self, message: impl Into<String>) {
        self.inner.inject_next_failure(message);
    }

    #[cfg(feature = "auth")]
    pub fn events(&self) -> Vec<AuditEvent> {
        self.inner.events()
    }
}

impl AuditSink for BarrierAuditSink {
    fn append(&self, event: AuditEvent) -> AuditFuture<'_> {
        let gate = self
            .gates
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pop_front();
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if let Some(g) = gate {
                g.entered.notify_one();
                g.release.notified().await;
                if let Some(reason) = g.fail_after_release {
                    return Err(AuditError::InjectedFailure { reason });
                }
            }
            inner.append(event).await
        })
    }
}

/// 模块生命周期轨迹记录器，用于验证拓扑初始化与逆拓扑停机顺序。
#[derive(Clone, Default)]
pub struct LifecycleTrace {
    events: Arc<Mutex<Vec<String>>>,
}

impl LifecycleTrace {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, event: impl Into<String>) {
        self.events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(event.into());
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// 可配置依赖、故障注入与受管后台任务的通用测试模块。
pub struct TraceModule {
    pub name: &'static str,
    pub provides: &'static [ServiceKey],
    pub requires: &'static [ServiceKey],
    pub trace: LifecycleTrace,
    pub fail_on_init: bool,
    pub init_gate: Option<(Arc<Notify>, Arc<Notify>)>,
    pub route_path: Option<&'static str>,
    pub route_id: Option<&'static str>,
    pub route_tag: &'static str,
    pub spawn_bg_task: bool,
}

impl TraceModule {
    pub fn new(name: &'static str, trace: LifecycleTrace) -> Self {
        Self {
            name,
            provides: &[],
            requires: &[],
            trace,
            fail_on_init: false,
            init_gate: None,
            route_path: None,
            route_id: None,
            route_tag: "ok",
            spawn_bg_task: false,
        }
    }

    pub fn provides(mut self, keys: &'static [ServiceKey]) -> Self {
        self.provides = keys;
        self
    }

    pub fn requires(mut self, keys: &'static [ServiceKey]) -> Self {
        self.requires = keys;
        self
    }

    pub fn fail_init(mut self) -> Self {
        self.fail_on_init = true;
        self
    }

    /// 在 `on_init` 内部挂起直到外部释放 `release`，用于精确锁死候选初始化窗口。
    pub fn with_init_gate(mut self, entered: Arc<Notify>, release: Arc<Notify>) -> Self {
        self.init_gate = Some((entered, release));
        self
    }

    pub fn with_route(mut self, path: &'static str, id: &'static str, tag: &'static str) -> Self {
        self.route_path = Some(path);
        self.route_id = Some(id);
        self.route_tag = tag;
        self
    }

    pub fn with_bg_task(mut self) -> Self {
        self.spawn_bg_task = true;
        self
    }
}

impl KastronModule for TraceModule {
    fn name(&self) -> &'static str {
        self.name
    }

    fn provides(&self) -> &'static [ServiceKey] {
        self.provides
    }

    fn requires(&self) -> &'static [ServiceKey] {
        self.requires
    }

    fn register_routes(&self, builder: KastronAppBuilder<()>) -> KastronAppBuilder<()> {
        let Some(path) = self.route_path else {
            return builder;
        };
        let id = self.route_id.unwrap_or(self.name);
        let tag = self.route_tag;
        let mod_name = self.name;
        builder.route(
            RouteSpec::get(id, path, AccessPolicy::public()),
            move || async move {
                ApiOk::new(json!({
                    "module": mod_name,
                    "tag": tag,
                }))
            },
        )
    }

    fn on_init<'a>(&'a self, ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let name = self.name;
        let trace = self.trace.clone();
        let fail = self.fail_on_init;
        let gate = self.init_gate.clone();
        let provides = self.provides;
        let spawn_bg = self.spawn_bg_task;
        Box::pin(async move {
            trace.push(format!("init:{name}"));
            if let Some((entered, release)) = gate {
                entered.notify_one();
                release.notified().await;
            }
            if fail {
                return Err(KastronError::internal(format!(
                    "injected init error in {name}"
                )));
            }
            for &key in provides {
                ctx.services()
                    .register(key, Arc::new(format!("svc:{name}")))
                    .map_err(|e| KastronError::internal(e.to_string()))?;
            }
            if spawn_bg {
                let task_trace = trace.clone();
                ctx.spawn_cancellable_task(format!("{name}-bg"), move |mut sig| async move {
                    sig.cancelled().await;
                    task_trace.push(format!("bg-stopped:{name}"));
                })
                .map_err(|e| KastronError::internal(e.to_string()))?;
            }
            Ok(())
        })
    }

    fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let name = self.name;
        let trace = self.trace.clone();
        Box::pin(async move {
            trace.push(format!("shutdown:{name}"));
            Ok(())
        })
    }
}

/// 构造带 `/version`（返回指定标签）与可选 `/stream`（真实慢流端点）的 Builder。
pub fn versioned_builder(label: &'static str, include_slow_stream: bool) -> KastronAppBuilder<()> {
    let mut builder = KastronApp::builder().route(
        RouteSpec::get("meta.version", "/version", AccessPolicy::public()),
        move || async move {
            ApiOk::new(json!({
                "label": label,
            }))
        },
    );
    if include_slow_stream {
        builder = builder.route(
            RouteSpec::get("stream.slow", "/stream", AccessPolicy::public()),
            move || async move {
                let body = Body::new(TickStreamBody {
                    first_sent: false,
                    interval: tokio::time::interval(Duration::from_millis(25)),
                });
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain; charset=utf-8")
                    .header("x-snapshot-label", label)
                    .body(body)
                    .expect("build slow stream response")
            },
        );
    }
    builder
}

/// 构造带确定性通道流 `/stream` 的快照 Builder，测试可通过返回的 `mpsc::Sender` 精确控制每帧时机。
pub fn gated_stream_builder(
    label: &'static str,
    rx: mpsc::Receiver<Bytes>,
) -> KastronAppBuilder<()> {
    let rx_slot = Arc::new(Mutex::new(Some(rx)));
    versioned_builder(label, false).route(
        RouteSpec::get("stream.gated", "/stream", AccessPolicy::public()),
        move || {
            let rx_slot = Arc::clone(&rx_slot);
            async move {
                let rx = rx_slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
                    .expect("gated /stream accepts one deterministic test client");
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain; charset=utf-8")
                    .header("x-snapshot-label", label)
                    .body(Body::new(ChannelStreamBody::new(rx)))
                    .expect("build gated stream response")
            }
        },
    )
}

/// 在流式连接上读取响应头并返回已收到的响应体前缀（绝不丢弃任何已读取字节）。
pub async fn read_stream_headers(stream: &mut TcpStream, expected_label: &str) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    let head_end = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
                return pos;
            }
            let n = stream.read(&mut tmp).await.expect("read stream headers");
            assert!(n > 0, "stream closed prematurely before headers");
            raw.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("timeout waiting for stream headers");

    let head_text = String::from_utf8_lossy(&raw[..head_end]);
    assert!(
        head_text.starts_with("HTTP/1.1 200 OK"),
        "unexpected status line: {head_text}"
    );
    let expected_header = format!("x-snapshot-label: {expected_label}");
    assert!(
        head_text.to_ascii_lowercase().contains(&expected_header),
        "expected header `{expected_header}`, got: {head_text}"
    );
    assert!(
        head_text
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "streaming response must use HTTP/1.1 chunked framing: {head_text}"
    );
    raw.split_off(head_end + 4)
}

/// 继续从流式连接读取，直到已累计的响应体原始字节包含指定标记子串。
pub async fn read_until_body_contains(
    stream: &mut TcpStream,
    body_wire: &mut Vec<u8>,
    needle: &[u8],
) {
    let mut tmp = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(2), async {
        while find_subslice(body_wire, needle).is_none() {
            let n = stream
                .read(&mut tmp)
                .await
                .expect("read gated stream frame");
            assert!(
                n > 0,
                "stream closed prematurely before receiving {:?}",
                String::from_utf8_lossy(needle)
            );
            body_wire.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .expect("timeout waiting for expected gated stream frame");
}

/// 带停机通知钩子的轻量模块，用于精确观测 `on_shutdown` 实际发生时机。
pub struct NotifyShutdownModule {
    pub name: &'static str,
    pub shutdown_flag: Arc<std::sync::atomic::AtomicBool>,
    pub shutdown_notify: Arc<Notify>,
}

impl KastronModule for NotifyShutdownModule {
    fn name(&self) -> &'static str {
        self.name
    }

    fn on_shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let flag = Arc::clone(&self.shutdown_flag);
        let notify = Arc::clone(&self.shutdown_notify);
        Box::pin(async move {
            flag.store(true, Ordering::Release);
            notify.notify_waiters();
            Ok(())
        })
    }
}
