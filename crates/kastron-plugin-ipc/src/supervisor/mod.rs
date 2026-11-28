pub mod actor;
pub mod breaker;
mod handshake;
mod outbound;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use crate::config::{PluginConfig, PrivilegeMode};
use crate::error::{IpcError, IpcResult};
use crate::platform::{SecurePipeServer, verify_binary_policy};
use crate::protocol::{
    CallerSnapshot, Cancel, CancelReason, InvokeRequest, InvokeResponse, ScopedSessionToken,
    TokenOperation,
};
use crate::supervisor::actor::{
    ActorChannels, ExternalLaunchState, InvokeCommand, LaunchMode, SessionStatus, SharedMetrics,
    spawn_supervisor_actor,
};

pub use crate::supervisor::breaker::{BreakerState, CircuitBreaker};

/// 外部预部署低权限侧车接入端点配置（配合 [`PrivilegeMode::ExternalLowPrivilegeSid`] 使用）。
#[derive(Clone, Debug)]
pub struct ExternalSidecarEndpoint {
    pub pipe_name: String,
    pub session_token: ScopedSessionToken,
}

impl ExternalSidecarEndpoint {
    pub fn new(pipe_name: impl Into<String>, session_token: ScopedSessionToken) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            session_token,
        }
    }
}

/// 宿主向插件侧车发起一次调用的输入参数。
#[derive(Clone, Debug)]
pub struct InvokeInput {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub caller: Option<CallerSnapshot>,
    /// 单次请求可选超时覆盖；最终有效截止时间始终收紧在 `min(timeout, config.budgets.default_request_timeout)`。
    pub timeout: Option<Duration>,
    pub idempotent: bool,
}

impl InvokeInput {
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            query: None,
            headers: Vec::new(),
            body: Bytes::new(),
            caller: None,
            timeout: None,
            idempotent: false,
        }
    }

    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    pub fn with_caller(mut self, caller: CallerSnapshot) -> Self {
        self.caller = Some(caller);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn with_idempotent(mut self, idempotent: bool) -> Self {
        self.idempotent = idempotent;
        self
    }
}

/// 插件客户端只读运行态可观测指标快照。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpcClientStats {
    pub inflight: usize,
    pub queued: usize,
    pub total_requests: u64,
    pub total_timeouts: u64,
    pub total_cancellations: u64,
    pub total_restarts: u64,
    pub breaker_state: BreakerState,
    pub active_pid: Option<u32>,
    pub ready: bool,
}

struct ClientInner {
    config: Arc<PluginConfig>,
    metrics: Arc<SharedMetrics>,
    total_capacity: Arc<Semaphore>,
    inflight_slots: Arc<Semaphore>,
    next_request_id: AtomicU64,
    invoke_tx: mpsc::Sender<InvokeCommand>,
    cancel_tx: mpsc::UnboundedSender<Cancel>,
    status_rx: watch::Receiver<SessionStatus>,
    shutdown_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

impl Drop for ClientInner {
    fn drop(&mut self) {
        // 最后一个句柄析构时触发停机通知，防止遗忘显式 `shutdown()` 导致受管侧车进程树泄漏。
        let _ = self.shutdown_tx.send(true);
    }
}

/// 面向宿主与 HTTP 网关的线程安全插件 IPC 客户端。
///
/// 内部由单个后台看门狗 Actor 驱动全部生命周期，外部通过有界并发信号量 + 有界等待队列
/// + RAII Drop Guard 保证任何正常、超时、取消或 panic 路径都 100% 释放许可并传播 `Cancel`。
#[derive(Clone)]
pub struct IpcPluginClient {
    inner: Arc<ClientInner>,
}

impl std::fmt::Debug for IpcPluginClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcPluginClient")
            .field("plugin_id", &self.inner.config.plugin_id)
            .field("stats", &self.stats())
            .finish()
    }
}

impl IpcPluginClient {
    /// 校验配置与二进制策略，并启动受管沙箱侧车及后台看门狗 Actor。
    pub fn start(config: PluginConfig) -> IpcResult<Self> {
        config.validate()?;
        if !matches!(config.privilege, PrivilegeMode::RestrictedCurrentUser) {
            return Err(IpcError::InvalidConfig(
                "PrivilegeMode::ExternalLowPrivilegeSid requires IpcPluginClient::start_external"
                    .to_string(),
            ));
        }
        verify_binary_policy(&config.binary)?;
        if !config.resources.working_dir.is_dir() {
            return Err(IpcError::InvalidConfig(
                "resources.working_dir does not exist or is not a directory".to_string(),
            ));
        }
        Self::start_with_mode(config, LaunchMode::Managed)
    }

    /// 启动外部低权限侧车接入模式（[`PrivilegeMode::ExternalLowPrivilegeSid`]）：
    /// 立即按 SDDL 绑定指定 Named Pipe，并由看门狗校验对端 SID 与会话令牌。
    pub fn start_external(
        config: PluginConfig,
        endpoint: ExternalSidecarEndpoint,
    ) -> IpcResult<Self> {
        config.validate()?;
        let allowed_sid = match &config.privilege {
            PrivilegeMode::ExternalLowPrivilegeSid { allowed_sid } => allowed_sid.clone(),
            PrivilegeMode::RestrictedCurrentUser => {
                return Err(IpcError::InvalidConfig(
                    "start_external requires PrivilegeMode::ExternalLowPrivilegeSid".to_string(),
                ));
            }
        };
        if endpoint.session_token.audience() != config.plugin_id {
            return Err(IpcError::TokenAudienceMismatch);
        }
        if !endpoint
            .session_token
            .allowed_ops()
            .contains(&TokenOperation::Handshake)
        {
            return Err(IpcError::TokenScopeDenied);
        }
        if endpoint.session_token.is_expired() {
            return Err(IpcError::TokenExpired);
        }

        let pipe_name = endpoint.pipe_name;
        let pipe_server = SecurePipeServer::bind_named(pipe_name.clone(), &config.privilege)?;
        Self::start_with_mode(
            config,
            LaunchMode::External(Box::new(ExternalLaunchState {
                pipe_name,
                pending_server: Some(pipe_server),
                allowed_sid,
                session_token: endpoint.session_token,
            })),
        )
    }

    fn start_with_mode(config: PluginConfig, mode: LaunchMode) -> IpcResult<Self> {
        let total_cap = config
            .budgets
            .max_inflight
            .checked_add(config.budgets.max_queue)
            .ok_or_else(|| {
                IpcError::InvalidConfig("budgets.max_inflight + max_queue overflow".to_string())
            })?;

        let config_arc = Arc::new(config);
        let metrics = Arc::new(SharedMetrics::new());
        let (invoke_tx, invoke_rx) =
            mpsc::channel(config_arc.budgets.max_inflight.saturating_mul(2).max(16));
        let (cancel_tx, cancel_rx) = mpsc::unbounded_channel();
        let (status_tx, status_rx) = watch::channel(SessionStatus::Starting);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (done_tx, done_rx) = watch::channel(false);

        let _handle = spawn_supervisor_actor(
            Arc::clone(&config_arc),
            mode,
            Arc::clone(&metrics),
            ActorChannels {
                invoke_rx,
                cancel_rx,
                shutdown_rx,
                status_tx,
                done_tx,
            },
        );

        let inner = Arc::new(ClientInner {
            total_capacity: Arc::new(Semaphore::new(total_cap)),
            inflight_slots: Arc::new(Semaphore::new(config_arc.budgets.max_inflight)),
            config: config_arc,
            metrics,
            next_request_id: AtomicU64::new(1),
            invoke_tx,
            cancel_tx,
            status_rx,
            shutdown_tx,
            done_rx,
        });

        Ok(Self { inner })
    }

    pub fn plugin_id(&self) -> &str {
        &self.inner.config.plugin_id
    }

    pub fn config(&self) -> &PluginConfig {
        &self.inner.config
    }

    /// 等待侧车完成首次（或恢复后）握手进入 `Ready` 状态，或在熔断打开/停机/超时时立即返回错误。
    pub async fn wait_ready(&self, timeout: Duration) -> IpcResult<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut rx = self.inner.status_rx.clone();
        loop {
            match *rx.borrow_and_update() {
                SessionStatus::Ready { .. } => return Ok(()),
                SessionStatus::CircuitOpen { open_until } => {
                    let now = Instant::now();
                    if now < open_until {
                        return Err(IpcError::CircuitOpen {
                            retry_after: open_until
                                .saturating_duration_since(now)
                                .max(Duration::from_millis(1)),
                        });
                    }
                }
                SessionStatus::Stopped => {
                    return Err(IpcError::SidecarUnavailable(
                        "plugin client shut down".to_string(),
                    ));
                }
                SessionStatus::Starting => {}
            }

            let changed = tokio::time::timeout_at(deadline, rx.changed()).await;
            match changed {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    return Err(IpcError::SidecarUnavailable(
                        "plugin supervisor exited".to_string(),
                    ));
                }
                Err(_) => {
                    return Err(IpcError::Timeout {
                        operation: "wait_ready",
                        timeout,
                    });
                }
            }
        }
    }

    /// 向插件侧车发起一次受预算、截止时间、并发上限与取消传播保护的调用。
    ///
    /// - 超过 `max_inflight + max_queue` 立即返回 `IpcError::Overloaded`；
    /// - 熔断打开期立即返回 `IpcError::CircuitOpen { retry_after }`；
    /// - 调用方丢弃返回的 Future 或超出截止时间，均会通过 RAII 守卫立刻投递 `Cancel` 帧并归还全部许可；
    /// - 请求一经写入传输层，遇到侧车崩溃/卡死绝不自动重试，立即返回错误交由上层决策。
    pub async fn invoke(&self, input: InvokeInput) -> IpcResult<InvokeResponse> {
        self.inner
            .metrics
            .total_requests
            .fetch_add(1, Ordering::Relaxed);

        let budgets = &self.inner.config.budgets;
        let effective_timeout = match input.timeout {
            Some(t) if t.is_zero() => {
                return Err(IpcError::InvalidConfig(
                    "invoke timeout must be non-zero".to_string(),
                ));
            }
            Some(t) => t.min(budgets.default_request_timeout),
            None => budgets.default_request_timeout,
        };

        if input.body.len() > budgets.max_body_bytes {
            return Err(IpcError::BodyTooLarge {
                size: input.body.len(),
                max: budgets.max_body_bytes,
            });
        }

        let filtered_headers = budgets
            .filter_request_headers(input.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        validate_header_budgets(
            &filtered_headers,
            budgets.max_headers,
            budgets.max_header_bytes,
        )?;

        self.check_fast_fail_status()?;

        let deadline = tokio::time::Instant::now() + effective_timeout;

        // 1) 总容量（max_inflight + max_queue）非阻塞准入，杜绝无界排队耗尽内存。
        let total_permit = self
            .inner
            .total_capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| IpcError::Overloaded {
                retry_after: Some(Duration::from_secs(1)),
            })?;
        let mut admission =
            AdmissionGuard::enter_queue(total_permit, Arc::clone(&self.inner.metrics));

        // 2) 在截止时间内等待并发执行槽位，同时监听熔断跳开或停机立即提前返回。
        let mut status_rx = self.inner.status_rx.clone();
        let inflight_permit = loop {
            check_status_snapshot(*status_rx.borrow_and_update())?;
            tokio::select! {
                biased;
                changed = status_rx.changed() => {
                    if changed.is_err() {
                        return Err(IpcError::SidecarUnavailable(
                            "plugin supervisor exited".to_string(),
                        ));
                    }
                    check_status_snapshot(*status_rx.borrow_and_update())?;
                }
                () = tokio::time::sleep_until(deadline) => {
                    self.inner
                        .metrics
                        .total_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(IpcError::Timeout {
                        operation: "invoke_queue",
                        timeout: effective_timeout,
                    });
                }
                res = self.inner.inflight_slots.clone().acquire_owned() => {
                    match res {
                        Ok(permit) => break permit,
                        Err(_) => {
                            return Err(IpcError::SidecarUnavailable(
                                "plugin client shut down".to_string(),
                            ));
                        }
                    }
                }
            }
        };

        admission.promote_to_inflight(inflight_permit);

        // 3) 若侧车尚未完成首次握手或正在重启（非熔断 Open），在剩余截止时间内等待 Ready。
        loop {
            match *status_rx.borrow_and_update() {
                SessionStatus::Ready { .. } => break,
                SessionStatus::CircuitOpen { open_until } => {
                    let now = Instant::now();
                    if now < open_until {
                        return Err(IpcError::CircuitOpen {
                            retry_after: open_until
                                .saturating_duration_since(now)
                                .max(Duration::from_millis(1)),
                        });
                    }
                }
                SessionStatus::Stopped => {
                    return Err(IpcError::SidecarUnavailable(
                        "plugin client shut down".to_string(),
                    ));
                }
                SessionStatus::Starting => {}
            }

            match tokio::time::timeout_at(deadline, status_rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    return Err(IpcError::SidecarUnavailable(
                        "plugin supervisor exited".to_string(),
                    ));
                }
                Err(_) => {
                    self.inner
                        .metrics
                        .total_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(IpcError::Timeout {
                        operation: "invoke_wait_ready",
                        timeout: effective_timeout,
                    });
                }
            }
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            self.inner
                .metrics
                .total_timeouts
                .fetch_add(1, Ordering::Relaxed);
            return Err(IpcError::Timeout {
                operation: "invoke",
                timeout: effective_timeout,
            });
        }

        let request_id = self.inner.next_request_id.fetch_add(1, Ordering::Relaxed);
        let request = InvokeRequest {
            request_id,
            method: input.method,
            path: input.path,
            query: input.query,
            headers: filtered_headers,
            body: input.body,
            caller: input.caller,
            deadline_ms: remaining.as_millis().clamp(1, u64::MAX as u128) as u64,
            idempotent: input.idempotent,
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        // 先部署 Drop Guard 再发送命令，保证一旦发往 actor 后无论任意取消点都能准确传播 Cancel。
        let mut cancel_guard = CancelOnDropGuard::new(
            request_id,
            self.inner.cancel_tx.clone(),
            Arc::clone(&self.inner.metrics),
        );

        let send_res = tokio::time::timeout_at(
            deadline,
            self.inner.invoke_tx.send(InvokeCommand {
                request,
                deadline,
                effective_timeout,
                reply_tx,
            }),
        )
        .await;
        match send_res {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                cancel_guard.disarm();
                return Err(IpcError::SidecarUnavailable(
                    "plugin supervisor channel closed".to_string(),
                ));
            }
            Err(_) => {
                cancel_guard.disarm();
                self.inner
                    .metrics
                    .total_timeouts
                    .fetch_add(1, Ordering::Relaxed);
                return Err(IpcError::Timeout {
                    operation: "invoke_dispatch",
                    timeout: effective_timeout,
                });
            }
        }

        match tokio::time::timeout_at(deadline, reply_rx).await {
            Ok(Ok(result)) => {
                cancel_guard.disarm();
                result
            }
            Ok(Err(_)) => {
                cancel_guard.disarm();
                Err(IpcError::SidecarUnavailable(
                    "sidecar connection closed before response".to_string(),
                ))
            }
            Err(_) => {
                cancel_guard.cancel_now(CancelReason::DeadlineExceeded);
                self.inner
                    .metrics
                    .total_timeouts
                    .fetch_add(1, Ordering::Relaxed);
                Err(IpcError::Timeout {
                    operation: "invoke",
                    timeout: effective_timeout,
                })
            }
        }
    }

    /// 读取当前可观测运行指标快照。
    pub fn stats(&self) -> IpcClientStats {
        let m = &self.inner.metrics;
        IpcClientStats {
            inflight: m.inflight.load(Ordering::Acquire),
            queued: m.queued.load(Ordering::Acquire),
            total_requests: m.total_requests.load(Ordering::Relaxed),
            total_timeouts: m.total_timeouts.load(Ordering::Relaxed),
            total_cancellations: m.total_cancellations.load(Ordering::Relaxed),
            total_restarts: m.total_restarts.load(Ordering::Relaxed),
            breaker_state: m.breaker_state(),
            active_pid: m.active_pid(),
            ready: m.ready.load(Ordering::Acquire),
        }
    }

    /// 触发优雅停机并等待后台看门狗彻底回收侧车进程树（并发幂等，共享同一终态）。
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        let mut done_rx = self.inner.done_rx.clone();
        while !*done_rx.borrow_and_update() {
            if done_rx.changed().await.is_err() {
                break;
            }
        }
    }

    fn check_fast_fail_status(&self) -> IpcResult<()> {
        check_status_snapshot(*self.inner.status_rx.borrow())
    }
}

fn check_status_snapshot(status: SessionStatus) -> IpcResult<()> {
    match status {
        SessionStatus::Stopped => Err(IpcError::SidecarUnavailable(
            "plugin client shut down".to_string(),
        )),
        SessionStatus::CircuitOpen { open_until } => {
            let now = Instant::now();
            if now < open_until {
                Err(IpcError::CircuitOpen {
                    retry_after: open_until
                        .saturating_duration_since(now)
                        .max(Duration::from_millis(1)),
                })
            } else {
                Ok(())
            }
        }
        SessionStatus::Starting | SessionStatus::Ready { .. } => Ok(()),
    }
}

fn validate_header_budgets(
    headers: &[(String, String)],
    max_headers: usize,
    max_header_bytes: usize,
) -> IpcResult<()> {
    if headers.len() > max_headers {
        return Err(IpcError::TooManyHeaders {
            count: headers.len(),
            max: max_headers,
        });
    }
    let total_bytes = headers.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len()).saturating_add(v.len())
    });
    if total_bytes > max_header_bytes {
        return Err(IpcError::HeadersTooLarge {
            size: total_bytes,
            max: max_header_bytes,
        });
    }
    Ok(())
}

/// RAII 准入与并发许可守卫：确保正常返回、超时、取消（Drop）与 panic 均 100% 归还计数与信号量。
struct AdmissionGuard {
    _total_permit: OwnedSemaphorePermit,
    _inflight_permit: Option<OwnedSemaphorePermit>,
    in_queue: bool,
    in_flight: bool,
    metrics: Arc<SharedMetrics>,
}

impl AdmissionGuard {
    fn enter_queue(total_permit: OwnedSemaphorePermit, metrics: Arc<SharedMetrics>) -> Self {
        metrics.queued.fetch_add(1, Ordering::AcqRel);
        Self {
            _total_permit: total_permit,
            _inflight_permit: None,
            in_queue: true,
            in_flight: false,
            metrics,
        }
    }

    fn promote_to_inflight(&mut self, inflight_permit: OwnedSemaphorePermit) {
        if self.in_queue {
            self.metrics.queued.fetch_sub(1, Ordering::AcqRel);
            self.in_queue = false;
        }
        self._inflight_permit = Some(inflight_permit);
        self.metrics.inflight.fetch_add(1, Ordering::AcqRel);
        self.in_flight = true;
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        if self.in_queue {
            self.metrics.queued.fetch_sub(1, Ordering::AcqRel);
        }
        if self.in_flight {
            self.metrics.inflight.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// RAII 取消传播守卫：调用方 Drop `invoke()` Future 时自动向看门狗投递 `Cancel { ClientDisconnected }`。
struct CancelOnDropGuard {
    request_id: u64,
    armed: bool,
    cancel_tx: mpsc::UnboundedSender<Cancel>,
    metrics: Arc<SharedMetrics>,
}

impl CancelOnDropGuard {
    fn new(
        request_id: u64,
        cancel_tx: mpsc::UnboundedSender<Cancel>,
        metrics: Arc<SharedMetrics>,
    ) -> Self {
        Self {
            request_id,
            armed: true,
            cancel_tx,
            metrics,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn cancel_now(&mut self, reason: CancelReason) {
        if self.armed {
            self.armed = false;
            self.metrics
                .total_cancellations
                .fetch_add(1, Ordering::Relaxed);
            let _ = self.cancel_tx.send(Cancel {
                request_id: self.request_id,
                reason,
            });
        }
    }
}

impl Drop for CancelOnDropGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            self.metrics
                .total_cancellations
                .fetch_add(1, Ordering::Relaxed);
            let _ = self.cancel_tx.send(Cancel {
                request_id: self.request_id,
                reason: CancelReason::ClientDisconnected,
            });
        }
    }
}
