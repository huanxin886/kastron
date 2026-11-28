use std::borrow::Cow;
use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use http::{Method, StatusCode};
use tracing::Subscriber;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{Registry, reload};

use crate::core::error::run_in_sanitized_panic_scope;
use crate::core::types::{RequestId, RouteId};

pub use tracing::Level;
pub use tracing::level_filters::LevelFilter;

/// 框架请求访问日志固定 `tracing` target。
pub const ACCESS_LOG_TARGET: &str = "kastron::access";

/// 有界非阻塞日志队列默认容量（满载后立即非阻塞丢弃并递增 `dropped_events()`）。
pub const DEFAULT_LOG_QUEUE_CAPACITY: usize = 1024;

/// 单条非阻塞日志缓冲上限（16 KiB），避免异常长行放大后台通道内存占用。
const DEFAULT_MAX_LOG_RECORD_BYTES: usize = 16 * 1024;

/// 结构化请求日志严格允许发出的全部字段白名单（严禁附带请求体、原始 query 或任何凭据头）。
pub const WHITELISTED_LOG_FIELDS: &[&str] = &[
    "request_id",
    "route_id",
    "method",
    "path_template",
    "status",
    "elapsed_ms",
    "caller_subject",
    "phase",
];

/// 请求响应生命周期观测阶段标签。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestLogPhase {
    HeadersCommitted,
    BodyCompleted,
    StreamAborted,
    LimitExceeded,
}

impl RequestLogPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HeadersCommitted => "headers_committed",
            Self::BodyCompleted => "body_completed",
            Self::StreamAborted => "stream_aborted",
            Self::LimitExceeded => "limit_exceeded",
        }
    }
}

/// 日志格式化输出模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogFormat {
    #[default]
    Compact,
    Json,
}

/// 结构化日志订阅器配置。
#[derive(Clone, Debug)]
pub struct LoggingConfig {
    pub format: LogFormat,
    pub ansi: bool,
    pub initial_level: LevelFilter,
    pub queue_capacity: usize,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Compact,
            ansi: true,
            initial_level: LevelFilter::INFO,
            queue_capacity: DEFAULT_LOG_QUEUE_CAPACITY,
        }
    }
}

impl LoggingConfig {
    pub fn json() -> Self {
        Self {
            format: LogFormat::Json,
            ansi: false,
            initial_level: LevelFilter::INFO,
            queue_capacity: DEFAULT_LOG_QUEUE_CAPACITY,
        }
    }

    pub fn compact() -> Self {
        Self::default()
    }

    pub fn with_ansi(mut self, ansi: bool) -> Self {
        self.ansi = ansi;
        self
    }

    pub fn with_level(mut self, level: LevelFilter) -> Self {
        self.initial_level = level;
        self
    }

    pub fn with_queue_capacity(mut self, capacity: usize) -> Self {
        self.queue_capacity = capacity.max(1);
        self
    }
}

#[derive(Debug)]
pub struct LogError {
    message: String,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LogError {}

/// 支持运行期无停机动态调整全局日志过滤级别的句柄。
#[derive(Clone)]
pub struct LogLevelHandle {
    inner: reload::Handle<LevelFilter, Registry>,
}

impl fmt::Debug for LogLevelHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogLevelHandle").finish()
    }
}

impl LogLevelHandle {
    pub fn set_level(&self, level: LevelFilter) -> Result<(), LogError> {
        self.inner.reload(level).map_err(|err| LogError {
            message: err.to_string(),
        })
    }

    pub fn current_level(&self) -> Result<LevelFilter, LogError> {
        self.inner.clone_current().ok_or_else(|| LogError {
            message: "log subscriber has been dropped".to_owned(),
        })
    }
}

enum LogWorkerMsg {
    Bytes(Vec<u8>),
    Flush(mpsc::SyncSender<()>),
    Shutdown,
}

/// 有界非阻塞日志写入器：热路径仅执行 `try_send`，队列满时立即丢弃并计数，绝不阻塞 Tokio worker。
#[derive(Clone)]
pub struct NonBlockingWriter {
    tx: SyncSender<LogWorkerMsg>,
    dropped: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    max_record_bytes: usize,
}

impl fmt::Debug for NonBlockingWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonBlockingWriter")
            .field("dropped_events", &self.dropped_events())
            .finish()
    }
}

/// 持有后台日志写线程生命周期与丢弃统计的守卫。
pub struct NonBlockingWriterGuard {
    tx: Option<SyncSender<LogWorkerMsg>>,
    dropped: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl fmt::Debug for NonBlockingWriterGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NonBlockingWriterGuard")
            .field("dropped_events", &self.dropped_events())
            .finish()
    }
}

impl NonBlockingWriterGuard {
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 等待后台线程刷出当前已入队的全部日志（用于测试与优雅停机，热路径不调用）。
    pub fn flush_blocking(&self) {
        if let Some(tx) = &self.tx {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if tx.send(LogWorkerMsg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    fn detach(mut self) {
        self.tx.take();
        self.worker.take();
    }
}

impl Drop for NonBlockingWriterGuard {
    fn drop(&mut self) {
        let Some(handle) = self.worker.take() else {
            return;
        };
        // 即使其他克隆的 NonBlockingWriter 仍被全局或局部 Subscriber 持有，
        // 也通过显式 shutdown 原子标志与 Shutdown 控制消息确保后台线程立即刷盘退出，绝不死锁。
        self.shutdown.store(true, Ordering::Release);
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(LogWorkerMsg::Shutdown);
        }
        let _ = handle.join();
    }
}

impl NonBlockingWriter {
    /// 启动单个独立后台写线程包装任意阻塞式 `Write` 目标，构造有界非阻塞写入器与守卫。
    pub fn spawn<W>(mut sink: W, queue_capacity: usize) -> (Self, NonBlockingWriterGuard)
    where
        W: Write + Send + 'static,
    {
        let cap = queue_capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<LogWorkerMsg>(cap);
        let dropped = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown);

        let worker = std::thread::Builder::new()
            .name("kastron-log-writer".to_owned())
            .spawn(move || {
                loop {
                    let msg = if worker_shutdown.load(Ordering::Acquire) {
                        match rx.try_recv() {
                            Ok(m) => m,
                            Err(_) => break,
                        }
                    } else {
                        match rx.recv() {
                            Ok(m) => m,
                            Err(_) => break,
                        }
                    };
                    match msg {
                        LogWorkerMsg::Bytes(bytes) => {
                            let _ = run_in_sanitized_panic_scope(|| {
                                let _ = sink.write_all(&bytes);
                            });
                        }
                        LogWorkerMsg::Flush(ack) => {
                            let _ = run_in_sanitized_panic_scope(|| {
                                let _ = sink.flush();
                            });
                            let _ = ack.send(());
                        }
                        LogWorkerMsg::Shutdown => break,
                    }
                }
                let _ = run_in_sanitized_panic_scope(|| {
                    let _ = sink.flush();
                });
            })
            .ok();

        let writer = Self {
            tx: tx.clone(),
            dropped: Arc::clone(&dropped),
            shutdown: Arc::clone(&shutdown),
            max_record_bytes: DEFAULT_MAX_LOG_RECORD_BYTES,
        };
        let guard = NonBlockingWriterGuard {
            tx: Some(tx),
            dropped,
            shutdown,
            worker,
        };
        (writer, guard)
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn dropped_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped)
    }

    fn enqueue_non_blocking(&self, buf: Vec<u8>) {
        if buf.is_empty() {
            return;
        }
        if self.shutdown.load(Ordering::Acquire) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        match self.tx.try_send(LogWorkerMsg::Bytes(buf)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub struct NonBlockingLineBuffer {
    owner: NonBlockingWriter,
    buf: Vec<u8>,
}

impl Write for NonBlockingLineBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let remaining = self.owner.max_record_bytes.saturating_sub(self.buf.len());
        if remaining > 0 {
            let take = data.len().min(remaining);
            self.buf.extend_from_slice(&data[..take]);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let payload = std::mem::take(&mut self.buf);
            self.owner.enqueue_non_blocking(payload);
        }
        Ok(())
    }
}

impl Drop for NonBlockingLineBuffer {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            let payload = std::mem::take(&mut self.buf);
            self.owner.enqueue_non_blocking(payload);
        }
    }
}

impl<'a> MakeWriter<'a> for NonBlockingWriter {
    type Writer = NonBlockingLineBuffer;

    fn make_writer(&'a self) -> Self::Writer {
        NonBlockingLineBuffer {
            owner: self.clone(),
            buf: Vec::with_capacity(256),
        }
    }
}

/// 基于任意 `MakeWriter` 构造支持 JSON / 紧凑彩色终端与动态调级的 `tracing` Subscriber。
pub fn build_subscriber_with_writer<W>(
    config: &LoggingConfig,
    make_writer: W,
) -> (Box<dyn Subscriber + Send + Sync>, LogLevelHandle)
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let (filter_layer, reload_handle) = reload::Layer::new(config.initial_level);
    let handle = LogLevelHandle {
        inner: reload_handle,
    };

    let subscriber: Box<dyn Subscriber + Send + Sync> = match config.format {
        LogFormat::Json => {
            let fmt_layer = tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(make_writer);
            Box::new(Registry::default().with(filter_layer).with(fmt_layer))
        }
        LogFormat::Compact => {
            let fmt_layer = tracing_subscriber::fmt::layer()
                .compact()
                .with_ansi(config.ansi)
                .with_writer(make_writer);
            Box::new(Registry::default().with(filter_layer).with(fmt_layer))
        }
    };

    (subscriber, handle)
}

/// 基于有界非阻塞队列包装任意阻塞式 `Write` 目标，返回 Subscriber、动态调级句柄与写入器守卫。
pub fn build_non_blocking_subscriber_with_writer<W>(
    config: &LoggingConfig,
    sink: W,
) -> (
    Box<dyn Subscriber + Send + Sync>,
    LogLevelHandle,
    NonBlockingWriterGuard,
)
where
    W: Write + Send + 'static,
{
    let (writer, guard) = NonBlockingWriter::spawn(sink, config.queue_capacity);
    let (subscriber, handle) = build_subscriber_with_writer(config, writer);
    (subscriber, handle, guard)
}

/// 初始化进程全局默认 `tracing` 订阅器（经由有界非阻塞后台写线程输出至标准输出），返回 [`LogLevelHandle`]。
pub fn try_init_logging(config: LoggingConfig) -> Result<LogLevelHandle, LogError> {
    let (writer, guard) = NonBlockingWriter::spawn(std::io::stdout(), config.queue_capacity);
    let (subscriber, handle) = build_subscriber_with_writer(&config, writer);
    tracing::subscriber::set_global_default(subscriber).map_err(|err| LogError {
        message: err.to_string(),
    })?;
    // 全局订阅器存活至进程退出，解除守卫的 Drop 关闭信号与 join，让后台写线程随全局订阅器常驻。
    guard.detach();
    Ok(handle)
}

#[derive(Default)]
struct MatchedRouteMeta {
    route_id: Option<RouteId>,
    path_template: Option<Arc<str>>,
    caller_subject: Option<Arc<str>>,
}

/// 单次请求的轻量白名单日志上下文。
///
/// 仅保存静态路由模板、不透明标识与明确标记的非敏感主体 ID，在物理结构上不持有 `HeaderMap`、`Uri` 或请求体引用。
pub(crate) struct RequestLogContext {
    request_id: RequestId,
    method: Method,
    started_at: tokio::time::Instant,
    matched: Mutex<MatchedRouteMeta>,
}

#[derive(Clone)]
pub(crate) struct RequestLogContextExt(pub(crate) Arc<RequestLogContext>);

#[inline]
fn is_access_log_enabled() -> bool {
    // 先在无锁 TLS 上过滤掉默认的 `NoSubscriber` 线程，防止并发无订阅器线程首次触碰静态
    // `DefaultCallsite` 时把 `Interest::never()` 写回全局缓存，覆盖局部 `with_default` 订阅器。
    let has_active_subscriber = tracing::dispatcher::get_default(|dispatch| {
        !dispatch.is::<tracing::subscriber::NoSubscriber>()
    });
    has_active_subscriber && tracing::enabled!(target: ACCESS_LOG_TARGET, Level::INFO)
}

impl RequestLogContext {
    #[inline]
    pub(crate) fn new_if_enabled(
        request_id: &RequestId,
        method: &Method,
        started_at: tokio::time::Instant,
    ) -> Option<Arc<Self>> {
        if !is_access_log_enabled() {
            return None;
        }
        Some(Arc::new(Self {
            request_id: request_id.clone(),
            method: method.clone(),
            started_at,
            matched: Mutex::new(MatchedRouteMeta::default()),
        }))
    }

    pub(crate) fn record_matched_route(&self, route_id: RouteId, path_template: Arc<str>) {
        if let Ok(mut guard) = self.matched.lock() {
            guard.route_id = Some(route_id);
            guard.path_template = Some(path_template);
        }
    }

    pub(crate) fn record_caller_subject(&self, subject: Arc<str>) {
        if let Ok(mut guard) = self.matched.lock() {
            guard.caller_subject = Some(subject);
        }
    }

    fn emit(&self, status: StatusCode, phase: RequestLogPhase) {
        let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
        let (route_id, path_template, caller_subject) = match self.matched.lock() {
            Ok(guard) => (
                guard.route_id.clone(),
                guard.path_template.clone(),
                guard.caller_subject.clone(),
            ),
            Err(poisoned) => {
                let guard = poisoned.into_inner();
                (
                    guard.route_id.clone(),
                    guard.path_template.clone(),
                    guard.caller_subject.clone(),
                )
            }
        };

        let request_id_str = sanitize_log_str(self.request_id.as_str());
        let route_id_str = sanitize_log_str(route_id.as_ref().map_or("", RouteId::as_str));
        let path_template_str = sanitize_log_str(path_template.as_deref().unwrap_or(""));
        let caller_subject_str = sanitize_log_str(caller_subject.as_deref().unwrap_or(""));

        // 1. 显式 `parent: None` + 独立 `target: "kastron::access"` 使 `event.is_root() == true`，
        //    确保 `tracing-subscriber`（含 Compact / Json 模式）的 `event_scope()` 返回 `None`，彻底免疫宿主父 span 敏感字段；
        // 2. 包裹在脱敏 panic 作用域中，确保自定义 Subscriber 的故障或 panic 绝不破坏请求生命周期或泄漏许可。
        let _ = run_in_sanitized_panic_scope(|| {
            tracing::info!(
                target: ACCESS_LOG_TARGET,
                parent: None,
                request_id = request_id_str.as_ref(),
                route_id = route_id_str.as_ref(),
                method = self.method.as_str(),
                path_template = path_template_str.as_ref(),
                status = status.as_u16(),
                elapsed_ms = elapsed_ms,
                caller_subject = caller_subject_str.as_ref(),
                phase = phase.as_str(),
                "http_request"
            );
        });
    }
}

/// 清洗外部可控日志字段中的控制字符与 Unicode 行分隔符，阻止 Compact 模式下伪造换行或注入终端 ANSI 转义序列。
fn sanitize_log_str(raw: &str) -> Cow<'_, str> {
    let is_unsafe_char = |ch: char| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}');
    if !raw.chars().any(is_unsafe_char) {
        return Cow::Borrowed(raw);
    }

    let mut escaped = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        if is_unsafe_char(ch) {
            for part in ch.escape_default() {
                escaped.push(part);
            }
        } else {
            escaped.push(ch);
        }
    }
    Cow::Owned(escaped)
}

/// 绑定在 `KastronResponseBody` 上的响应体阶段单次发射守卫。
pub(crate) struct RequestBodyLogGuard {
    ctx: Arc<RequestLogContext>,
    status: StatusCode,
}

impl RequestBodyLogGuard {
    pub(crate) fn emit_body_completed(self) {
        self.ctx.emit(self.status, RequestLogPhase::BodyCompleted);
    }

    pub(crate) fn emit_stream_aborted(self) {
        self.ctx.emit(self.status, RequestLogPhase::StreamAborted);
    }

    pub(crate) fn emit_limit_exceeded(self) {
        self.ctx.emit(self.status, RequestLogPhase::LimitExceeded);
    }
}

#[inline]
pub(crate) fn commit_headers_and_arm_body(
    ctx_opt: Option<Arc<RequestLogContext>>,
    status: StatusCode,
) -> Option<RequestBodyLogGuard> {
    let ctx = ctx_opt?;
    ctx.emit(status, RequestLogPhase::HeadersCommitted);
    Some(RequestBodyLogGuard { ctx, status })
}
