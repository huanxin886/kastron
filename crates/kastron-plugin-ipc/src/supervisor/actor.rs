use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::PluginConfig;
use crate::error::{IpcError, IpcResult};
use crate::platform::{ManagedSidecar, SecurePipeServer, VerifiedPeer, random_bytes};
use crate::protocol::{
    Cancel, CancelReason, CodecLimits, Frame, InvokeRequest, InvokeResponse, Ping, Pong,
    ScopedSessionToken, Shutdown, encode_frame_checked, read_frame, write_encoded_frame,
};
use crate::supervisor::breaker::{BreakerState, CircuitBreaker};
use crate::supervisor::handshake::{establish_session, wait_optional_sidecar_exit};
use crate::supervisor::outbound::OutboundQueue;

const TERMINATE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);

/// 看门狗生命周期共享状态快照，供调用方快速失败或等待就绪。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionStatus {
    Starting,
    Ready { pid: u32 },
    CircuitOpen { open_until: Instant },
    Stopped,
}

/// 握手成功后从 [`ScopedSessionToken`] 派生的会话级操作授权。
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionCapabilities {
    pub(crate) can_invoke: bool,
    pub(crate) can_ping: bool,
    pub(crate) can_shutdown: bool,
}

/// 宿主客户端与后台看门狗共享的只读可观测指标。
pub(crate) struct SharedMetrics {
    pub(crate) inflight: AtomicUsize,
    pub(crate) queued: AtomicUsize,
    pub(crate) total_requests: AtomicU64,
    pub(crate) total_timeouts: AtomicU64,
    pub(crate) total_cancellations: AtomicU64,
    pub(crate) total_restarts: AtomicU64,
    pub(crate) active_pid: AtomicU32,
    pub(crate) ready: AtomicBool,
    pub(crate) breaker_state: Mutex<BreakerState>,
}

impl SharedMetrics {
    pub(crate) fn new() -> Self {
        Self {
            inflight: AtomicUsize::new(0),
            queued: AtomicUsize::new(0),
            total_requests: AtomicU64::new(0),
            total_timeouts: AtomicU64::new(0),
            total_cancellations: AtomicU64::new(0),
            total_restarts: AtomicU64::new(0),
            active_pid: AtomicU32::new(0),
            ready: AtomicBool::new(false),
            breaker_state: Mutex::new(BreakerState::Closed),
        }
    }

    pub(crate) fn set_breaker_state(&self, state: BreakerState) {
        let mut guard = self
            .breaker_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = state;
    }

    pub(crate) fn breaker_state(&self) -> BreakerState {
        *self
            .breaker_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn set_ready(&self, pid: u32) {
        self.active_pid.store(pid, Ordering::Release);
        self.ready.store(true, Ordering::Release);
    }

    pub(crate) fn clear_ready(&self) {
        self.ready.store(false, Ordering::Release);
        self.active_pid.store(0, Ordering::Release);
    }

    pub(crate) fn active_pid(&self) -> Option<u32> {
        let pid = self.active_pid.load(Ordering::Acquire);
        if pid == 0 { None } else { Some(pid) }
    }
}

/// 发送给看门狗 Actor 的单次调用请求（携带绝对截止时间与有效超时，便于出站前重算剩余毫秒数）。
pub(crate) struct InvokeCommand {
    pub(crate) request: InvokeRequest,
    pub(crate) deadline: tokio::time::Instant,
    pub(crate) effective_timeout: Duration,
    pub(crate) reply_tx: oneshot::Sender<IpcResult<InvokeResponse>>,
}

/// 外部预部署低权限侧车接入运行态。
pub(crate) struct ExternalLaunchState {
    pub(crate) pipe_name: String,
    pub(crate) pending_server: Option<SecurePipeServer>,
    pub(crate) allowed_sid: String,
    pub(crate) session_token: ScopedSessionToken,
}

/// 后台看门狗运行模式：受管子进程模式或外部预部署低权限侧车接入模式。
pub(crate) enum LaunchMode {
    Managed,
    External(Box<ExternalLaunchState>),
}

pub(crate) struct ActorChannels {
    pub(crate) invoke_rx: mpsc::Receiver<InvokeCommand>,
    pub(crate) cancel_rx: mpsc::UnboundedReceiver<Cancel>,
    pub(crate) shutdown_rx: watch::Receiver<bool>,
    pub(crate) status_tx: watch::Sender<SessionStatus>,
    pub(crate) done_tx: watch::Sender<bool>,
}

pub(crate) struct ActiveSession {
    pub(crate) sidecar: Option<ManagedSidecar>,
    pub(crate) peer: VerifiedPeer,
    pub(crate) limits: CodecLimits,
    pub(crate) max_inflight: usize,
    pub(crate) capabilities: SessionCapabilities,
}

enum SessionOutcome {
    ShutdownRequested,
    Fault,
}

/// 启动后台取消安全单连接看门狗 + 多路复用 Actor。
pub(crate) fn spawn_supervisor_actor(
    config: Arc<PluginConfig>,
    mode: LaunchMode,
    metrics: Arc<SharedMetrics>,
    channels: ActorChannels,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let breaker = CircuitBreaker::new(&config.supervisor);
        let mut actor = SupervisorActor {
            config,
            mode,
            metrics,
            breaker,
            invoke_rx: channels.invoke_rx,
            cancel_rx: channels.cancel_rx,
            shutdown_rx: channels.shutdown_rx,
            status_tx: channels.status_tx,
            done_tx: channels.done_tx,
            launch_count: 0,
        };
        actor.run().await;
    })
}

struct SupervisorActor {
    config: Arc<PluginConfig>,
    mode: LaunchMode,
    metrics: Arc<SharedMetrics>,
    breaker: CircuitBreaker,
    invoke_rx: mpsc::Receiver<InvokeCommand>,
    cancel_rx: mpsc::UnboundedReceiver<Cancel>,
    shutdown_rx: watch::Receiver<bool>,
    status_tx: watch::Sender<SessionStatus>,
    done_tx: watch::Sender<bool>,
    launch_count: u64,
}

impl SupervisorActor {
    async fn run(&mut self) {
        loop {
            if self.is_shutdown_requested() {
                break;
            }

            // 1) 熔断器准入检查：Open 状态下仅在冷却到期前拒绝新请求并休眠，避免重启风暴。
            let now = Instant::now();
            match self.breaker.try_begin_launch_at(now) {
                Ok(()) => {
                    self.metrics.set_breaker_state(self.breaker.state());
                    let _ = self.status_tx.send(SessionStatus::Starting);
                }
                Err(wait_dur) => {
                    let state = self.breaker.state();
                    self.metrics.set_breaker_state(state);
                    if let BreakerState::Open { open_until } = state {
                        let _ = self
                            .status_tx
                            .send(SessionStatus::CircuitOpen { open_until });
                    }
                    if !self.wait_backoff_or_shutdown(wait_dur).await {
                        break;
                    }
                    continue;
                }
            }

            // 2) 建立受管或外部侧车会话并完成 PID/SID 核验与 Hello/HelloAck 令牌握手。
            if self.launch_count > 0 {
                self.metrics.total_restarts.fetch_add(1, Ordering::Relaxed);
            }
            self.launch_count = self.launch_count.saturating_add(1);

            let session = match establish_session(
                &mut self.mode,
                &self.config,
                &mut self.shutdown_rx,
            )
            .await
            {
                Ok(Some(session)) => session,
                Ok(None) => break,
                Err(_err) => {
                    let backoff = self.record_failure_and_publish();
                    if !self.wait_backoff_or_shutdown(backoff).await {
                        break;
                    }
                    continue;
                }
            };

            // 3) 握手就绪不立即清零故障窗口，须持续健康满 `min_healthy_duration` 后才重置熔断器。
            let peer_pid = session.peer.client_pid;
            self.breaker.record_handshake_ready();
            self.metrics.set_breaker_state(self.breaker.state());
            self.metrics.set_ready(peer_pid);
            let _ = self.status_tx.send(SessionStatus::Ready { pid: peer_pid });

            let outcome = self.run_active_session(session).await;
            self.metrics.clear_ready();

            match outcome {
                SessionOutcome::ShutdownRequested => break,
                SessionOutcome::Fault => {
                    let backoff = self.record_failure_and_publish();
                    if !self.wait_backoff_or_shutdown(backoff).await {
                        break;
                    }
                }
            }
        }

        // 终态收尾：标记 Stopped、排空队列中尚未派发的请求并唤醒所有等待 shutdown() 的调用方。
        self.metrics.clear_ready();
        let _ = self.status_tx.send(SessionStatus::Stopped);
        self.fail_queued_invokes(|| {
            IpcError::SidecarUnavailable("plugin supervisor stopped".to_string())
        });
        let _ = self.done_tx.send(true);
    }

    fn is_shutdown_requested(&self) -> bool {
        *self.shutdown_rx.borrow()
    }

    fn record_failure_and_publish(&mut self) -> Duration {
        let wait = self.breaker.record_failure();
        let state = self.breaker.state();
        self.metrics.set_breaker_state(state);
        match state {
            BreakerState::Open { open_until } => {
                let _ = self
                    .status_tx
                    .send(SessionStatus::CircuitOpen { open_until });
                self.fail_queued_invokes(|| IpcError::CircuitOpen {
                    retry_after: open_until
                        .saturating_duration_since(Instant::now())
                        .max(Duration::from_millis(1)),
                });
            }
            BreakerState::Closed | BreakerState::HalfOpen => {
                let _ = self.status_tx.send(SessionStatus::Starting);
            }
        }
        wait
    }

    /// 退避/冷却等待期间持续响应停机信号与拒收新到达的请求（熔断 Open 时立即返 `CircuitOpen`）。
    async fn wait_backoff_or_shutdown(&mut self, duration: Duration) -> bool {
        let sleep = tokio::time::sleep(duration);
        tokio::pin!(sleep);

        loop {
            tokio::select! {
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        return false;
                    }
                }
                () = &mut sleep => {
                    return !self.is_shutdown_requested();
                }
                maybe_cmd = self.invoke_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => {
                            let err = self.unavailable_error_now();
                            let _ = cmd.reply_tx.send(Err(err));
                        }
                        None => return false,
                    }
                }
                _ = self.cancel_rx.recv() => {}
            }
        }
    }

    fn unavailable_error_now(&self) -> IpcError {
        if self.is_shutdown_requested() {
            return IpcError::SidecarUnavailable("plugin client is shutting down".to_string());
        }
        if let Some(retry_after) = self.breaker.retry_after() {
            return IpcError::CircuitOpen { retry_after };
        }
        IpcError::SidecarUnavailable("sidecar is restarting".to_string())
    }

    fn fail_queued_invokes<F>(&mut self, make_err: F)
    where
        F: Fn() -> IpcError,
    {
        while let Ok(cmd) = self.invoke_rx.try_recv() {
            let _ = cmd.reply_tx.send(Err(make_err()));
        }
    }

    /// 活跃会话单连接全双工主循环。
    ///
    /// 通过独立 `reader_task` 与带帧写超时 + 有序控制优先级的 `writer_task` 实现取消安全多路复用，
    /// 彻底杜绝半帧丢失、写端饥饿与取消越序。
    async fn run_active_session(&mut self, session: ActiveSession) -> SessionOutcome {
        let ActiveSession {
            sidecar,
            peer,
            limits,
            max_inflight,
            capabilities,
        } = session;
        let (mut pipe_reader, mut pipe_writer) = peer.split();

        let queue_cap = max_inflight.saturating_mul(2).max(16);
        let (frame_tx, mut frame_rx) = mpsc::channel::<IpcResult<Frame>>(queue_cap);
        let outbound = Arc::new(OutboundQueue::new(queue_cap, queue_cap.max(32)));
        let (writer_err_tx, mut writer_err_rx) = oneshot::channel::<IpcError>();
        let write_timeout = self.config.supervisor.heartbeat_timeout;

        let reader_handle = tokio::spawn(async move {
            loop {
                let res = read_frame(&mut pipe_reader, &limits).await;
                let is_err = res.is_err();
                if frame_tx.send(res).await.is_err() || is_err {
                    break;
                }
            }
        });

        let outbound_writer = Arc::clone(&outbound);
        let writer_handle = tokio::spawn(async move {
            while let Some((encoded, on_sent)) = outbound_writer.pop_next().await {
                match tokio::time::timeout(
                    write_timeout,
                    write_encoded_frame(&mut pipe_writer, &encoded),
                )
                .await
                {
                    Ok(Ok(())) => {
                        if let Some(tx) = on_sent {
                            let _ = tx.send(tokio::time::Instant::now());
                        }
                    }
                    Ok(Err(err)) => {
                        let _ = writer_err_tx.send(err);
                        break;
                    }
                    Err(_) => {
                        let _ = writer_err_tx.send(IpcError::Timeout {
                            operation: "pipe_write_frame",
                            timeout: write_timeout,
                        });
                        break;
                    }
                }
            }
        });

        let mut inflight: HashMap<u64, oneshot::Sender<IpcResult<InvokeResponse>>> = HashMap::new();
        let mut waiting_cmds: VecDeque<InvokeCommand> = VecDeque::new();
        let mut early_cancels: HashSet<u64> = HashSet::new();
        let hb_interval_dur = self.config.supervisor.heartbeat_interval;
        let hb_timeout_dur = self.config.supervisor.heartbeat_timeout;
        let mut heartbeat_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + hb_interval_dur,
            hb_interval_dur,
        );
        heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut pending_ping: Option<(u64, Option<tokio::time::Instant>)> = None;
        let mut ping_sent_rx: Option<oneshot::Receiver<tokio::time::Instant>> = None;

        // 最小稳定健康期定时器：仅在会话持续存活满此期限后才重置熔断器历史故障窗口。
        let mut health_deadline =
            if self.breaker.consecutive_failures() > 0 || !self.breaker.state().is_closed() {
                Some(tokio::time::Instant::now() + self.breaker.min_healthy_duration())
            } else {
                None
            };

        let fault_reason: Option<String> = loop {
            if self.is_shutdown_requested() {
                break None;
            }
            let ping_deadline = pending_ping.and_then(|(_, d)| d);
            tokio::select! {
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break None;
                    }
                }

                () = sleep_optional_deadline(ping_deadline) => {
                    break Some("sidecar hung: heartbeat pong timeout".to_string());
                }

                sent_res = recv_optional_oneshot(&mut ping_sent_rx) => {
                    ping_sent_rx = None;
                    if let Ok(sent_at) = sent_res {
                        if let Some((nonce, _)) = pending_ping {
                            // 心跳超时严格从 Ping 真正写入管道起算，避免队列短暂排队误杀健康侧车。
                            pending_ping = Some((nonce, Some(sent_at + hb_timeout_dur)));
                        }
                    }
                }

                () = sleep_optional_deadline(health_deadline) => {
                    health_deadline = None;
                    self.breaker.record_success();
                    self.metrics.set_breaker_state(BreakerState::Closed);
                }

                exit_res = wait_optional_sidecar_exit(sidecar.as_ref()) => {
                    let msg = match exit_res {
                        Ok(code) => format!("sidecar crashed with exit code {code}"),
                        Err(err) => format!("sidecar process monitor failed: {err}"),
                    };
                    break Some(msg);
                }

                writer_err = &mut writer_err_rx => {
                    let msg = match writer_err {
                        Ok(err) => format!("sidecar pipe write failed: {err}"),
                        Err(_) => "sidecar writer task terminated unexpectedly".to_string(),
                    };
                    break Some(msg);
                }

                maybe_cancel = self.cancel_rx.recv() => {
                    if let Some(cancel) = maybe_cancel {
                        if let Some(pos) = waiting_cmds
                            .iter()
                            .position(|c| c.request.request_id == cancel.request_id)
                        {
                            waiting_cmds.remove(pos);
                        } else if inflight.remove(&cancel.request_id).is_some() {
                            if let Ok(encoded) = encode_frame_checked(&Frame::Cancel(cancel), &limits) {
                                outbound.cancel_or_drop_request(cancel.request_id, encoded);
                            }
                            dispatch_waiting_commands(
                                &mut waiting_cmds,
                                &mut inflight,
                                &mut early_cancels,
                                &outbound,
                                &limits,
                                max_inflight,
                                capabilities,
                            );
                        } else if early_cancels.len() < queue_cap.saturating_mul(2) {
                            early_cancels.insert(cancel.request_id);
                        }
                    }
                }

                maybe_frame = frame_rx.recv() => {
                    match maybe_frame {
                        Some(Ok(Frame::InvokeResponse(resp))) => {
                            if let Some(reply_tx) = inflight.remove(&resp.request_id) {
                                let _ = reply_tx.send(Ok(resp));
                            }
                            dispatch_waiting_commands(
                                &mut waiting_cmds,
                                &mut inflight,
                                &mut early_cancels,
                                &outbound,
                                &limits,
                                max_inflight,
                                capabilities,
                            );
                        }
                        Some(Ok(Frame::Pong(Pong { nonce }))) => {
                            if let Some((expected, _)) = pending_ping {
                                if expected == nonce {
                                    pending_ping = None;
                                    ping_sent_rx = None;
                                }
                            }
                        }
                        Some(Ok(other)) => {
                            break Some(format!(
                                "protocol violation: unexpected frame {:?} from sidecar",
                                other.frame_type()
                            ));
                        }
                        Some(Err(err)) => {
                            break Some(format!("sidecar connection fault: {err}"));
                        }
                        None => {
                            break Some("sidecar reader channel closed".to_string());
                        }
                    }
                }

                _ = heartbeat_tick.tick() => {
                    if !capabilities.can_ping {
                        continue;
                    }
                    if pending_ping.is_none() {
                        let nonce = random_ping_nonce();
                        let Ok(encoded) = encode_frame_checked(&Frame::Ping(Ping { nonce }), &limits) else {
                            break Some("failed to encode heartbeat ping".to_string());
                        };
                        let (sent_tx, sent_rx) = oneshot::channel();
                        pending_ping = Some((nonce, None));
                        ping_sent_rx = Some(sent_rx);
                        if !outbound.push_control(encoded, Some(sent_tx)) {
                            break Some("sidecar hung: control write queue saturated".to_string());
                        }
                    }
                }

                maybe_cmd = self.invoke_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => {
                            waiting_cmds.push_back(cmd);
                            dispatch_waiting_commands(
                                &mut waiting_cmds,
                                &mut inflight,
                                &mut early_cancels,
                                &outbound,
                                &limits,
                                max_inflight,
                                capabilities,
                            );
                        }
                        None => break None,
                    }
                }
            }
        };

        if let Some(reason) = fault_reason {
            // 故障红线：先立即中止读写任务并失败全部在途与待发请求（不阻塞调用方），再异步确认 Job 进程树清零。
            outbound.close();
            reader_handle.abort();
            writer_handle.abort();
            for cmd in waiting_cmds.drain(..) {
                let _ = cmd
                    .reply_tx
                    .send(Err(IpcError::SidecarUnavailable(reason.clone())));
            }
            for (_, reply_tx) in inflight.drain() {
                let _ = reply_tx.send(Err(IpcError::SidecarUnavailable(reason.clone())));
            }
            if let Some(sc) = sidecar {
                let _ = sc.terminate_tree_async(TERMINATE_CONFIRM_TIMEOUT).await;
            }
            return SessionOutcome::Fault;
        }

        // 优雅停机流程：下发 Shutdown 帧并等待宽限期内排空/退出，到期后异步 `TerminateJobObject` 兜底确认清零。
        for cmd in waiting_cmds.drain(..) {
            let _ = cmd.reply_tx.send(Err(IpcError::Cancelled {
                request_id: cmd.request.request_id,
                reason: CancelReason::HostShutdown,
            }));
        }
        let grace = self.config.supervisor.shutdown_grace;
        if capabilities.can_shutdown {
            let grace_ms = grace.as_millis().min(u64::MAX as u128) as u64;
            if let Ok(encoded) =
                encode_frame_checked(&Frame::Shutdown(Shutdown { grace_ms }), &limits)
            {
                let _ = outbound.push_control(encoded, None);
            }
        }
        let grace_deadline = tokio::time::Instant::now() + grace;

        loop {
            if sidecar.is_none() && inflight.is_empty() {
                break;
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(grace_deadline) => break,
                _ = wait_optional_sidecar_exit(sidecar.as_ref()) => break,
                maybe_frame = frame_rx.recv() => {
                    match maybe_frame {
                        Some(Ok(Frame::InvokeResponse(resp))) => {
                            if let Some(reply_tx) = inflight.remove(&resp.request_id) {
                                let _ = reply_tx.send(Ok(resp));
                            }
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => break,
                    }
                }
            }
        }

        outbound.close();
        reader_handle.abort();
        writer_handle.abort();
        for (request_id, reply_tx) in inflight.drain() {
            let _ = reply_tx.send(Err(IpcError::Cancelled {
                request_id,
                reason: CancelReason::HostShutdown,
            }));
        }
        if let Some(sc) = sidecar {
            let _ = sc.terminate_tree_async(TERMINATE_CONFIRM_TIMEOUT).await;
        }

        SessionOutcome::ShutdownRequested
    }
}

fn dispatch_waiting_commands(
    waiting_cmds: &mut VecDeque<InvokeCommand>,
    inflight: &mut HashMap<u64, oneshot::Sender<IpcResult<InvokeResponse>>>,
    early_cancels: &mut HashSet<u64>,
    outbound: &OutboundQueue,
    limits: &CodecLimits,
    max_inflight: usize,
    capabilities: SessionCapabilities,
) {
    while inflight.len() < max_inflight {
        let Some(mut cmd) = waiting_cmds.pop_front() else {
            break;
        };
        let req_id = cmd.request.request_id;
        if early_cancels.remove(&req_id) || cmd.reply_tx.is_closed() {
            continue;
        }
        if !capabilities.can_invoke {
            let _ = cmd.reply_tx.send(Err(IpcError::TokenScopeDenied));
            continue;
        }
        let remaining = cmd
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = cmd.reply_tx.send(Err(IpcError::Timeout {
                operation: "invoke",
                timeout: cmd.effective_timeout,
            }));
            continue;
        }
        cmd.request.deadline_ms = remaining.as_millis().clamp(1, u64::MAX as u128) as u64;

        // 出站前完整预编码校验：单请求超协商帧上限直接返 413，绝不毁坏整条连接。
        let encoded = match encode_frame_checked(&Frame::InvokeRequest(cmd.request), limits) {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = cmd.reply_tx.send(Err(err));
                continue;
            }
        };

        inflight.insert(req_id, cmd.reply_tx);
        if !outbound.push_request(req_id, encoded) {
            if let Some(tx) = inflight.remove(&req_id) {
                let _ = tx.send(Err(IpcError::Overloaded {
                    retry_after: Some(Duration::from_secs(1)),
                }));
            }
        }
    }
}

async fn recv_optional_oneshot(
    rx: &mut Option<oneshot::Receiver<tokio::time::Instant>>,
) -> Result<tokio::time::Instant, oneshot::error::RecvError> {
    match rx {
        Some(receiver) => receiver.await,
        None => std::future::pending().await,
    }
}

fn random_ping_nonce() -> u64 {
    let mut bytes = [0u8; 8];
    if random_bytes(&mut bytes).is_ok() {
        let val = u64::from_be_bytes(bytes);
        if val != 0 {
            return val;
        }
    }
    1
}

async fn sleep_optional_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(target) => tokio::time::sleep_until(target).await,
        None => std::future::pending::<()>().await,
    }
}
