use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::directory::SessionId;
use crate::error::ClusterResult;
use crate::identity::{ChannelKind, NodeIdentity, RevocationReader};
use crate::protocol::{CloseReason, ControlFrame, read_control_frame};
use crate::transport::{read_control_frame_timeout, write_control_frame_timeout};
use crate::worker::config::{WorkerClusterConfig, WorkerHandler, WorkerState, WorkerStats};
use crate::worker::stream::{
    classify_connect_error, connect_channel, handle_worker_data_stream, teardown_drivers,
    wait_bool_true, wait_u64_changed,
};

const WORKER_CONTROL_INBOUND_CAP: usize = 16;
const MAX_CERT_EXPIRY_STEP_SECS: u64 = 86_400;

pub(crate) struct WorkerSharedState {
    pub(crate) state: Mutex<WorkerState>,
    pub(crate) current_session_id: Mutex<Option<SessionId>>,
    pub(crate) last_close_reason: Mutex<Option<CloseReason>>,
    pub(crate) active_tx: watch::Sender<Option<SessionId>>,
    pub(crate) connect_attempts: AtomicU64,
    pub(crate) sessions_activated: AtomicU64,
    pub(crate) heartbeats_sent: AtomicU64,
    pub(crate) heartbeat_acks: AtomicU64,
    pub(crate) requests_handled: AtomicU64,
    pub(crate) requests_cancelled: AtomicU64,
    pub(crate) active_inflight: AtomicUsize,
}

impl WorkerSharedState {
    pub(crate) fn new() -> Self {
        let (active_tx, _) = watch::channel(None);
        Self {
            state: Mutex::new(WorkerState::Connecting),
            current_session_id: Mutex::new(None),
            last_close_reason: Mutex::new(None),
            active_tx,
            connect_attempts: AtomicU64::new(0),
            sessions_activated: AtomicU64::new(0),
            heartbeats_sent: AtomicU64::new(0),
            heartbeat_acks: AtomicU64::new(0),
            requests_handled: AtomicU64::new(0),
            requests_cancelled: AtomicU64::new(0),
            active_inflight: AtomicUsize::new(0),
        }
    }

    pub(crate) fn set_state(&self, next: WorkerState) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        *guard = next;
    }

    pub(crate) fn set_active_session(&self, sid: Option<SessionId>) {
        {
            let mut guard = self
                .current_session_id
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *guard = sid.clone();
        }
        // 使用 send_replace 防止先激活后 wait_active() 订阅丢失就绪值（Low #1）。
        let _ = self.active_tx.send_replace(sid);
    }

    pub(crate) fn set_last_close_reason(&self, reason: CloseReason) {
        let mut guard = self
            .last_close_reason
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some(reason);
    }

    pub(crate) fn snapshot(&self, tls_cert_generation: u64) -> WorkerStats {
        let state = *self.state.lock().unwrap_or_else(|p| p.into_inner());
        let current_session_id = self
            .current_session_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let last_close_reason = *self
            .last_close_reason
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        WorkerStats {
            state,
            current_session_id,
            connect_attempts: self.connect_attempts.load(Ordering::Acquire),
            sessions_activated: self.sessions_activated.load(Ordering::Acquire),
            heartbeats_sent: self.heartbeats_sent.load(Ordering::Acquire),
            heartbeat_acks: self.heartbeat_acks.load(Ordering::Acquire),
            requests_handled: self.requests_handled.load(Ordering::Acquire),
            requests_cancelled: self.requests_cancelled.load(Ordering::Acquire),
            active_inflight: self.active_inflight.load(Ordering::Acquire),
            last_close_reason,
            tls_cert_generation,
        }
    }
}

pub(crate) struct SessionOutcome {
    pub(crate) was_activated: bool,
    pub(crate) close_reason: Option<CloseReason>,
}

/// 运行单代 Worker 主动出站双通道会话。
///
/// 关键不变量：
/// - 建连前锁定单次 `TlsMaterialSnapshot`，确保控制面与业务面采用同一证书代次（High #3）；
/// - 强校双通道对端 Master `NodeIdentity` 完全一致并实时监控双方证书到期与吊销（High #3）；
/// - 控制流采用独立持久 reader 任务，杜绝 `select!` 中分片读取消丢字节（High #4）；
/// - 强校 `SessionActivate.accepted_route_version == config.route_version`（High #8）。
pub(crate) async fn run_single_session(
    config: &WorkerClusterConfig,
    expected_master_env: &str,
    local_revocations: Option<&RevocationReader>,
    handler: Arc<dyn WorkerHandler>,
    shared: Arc<WorkerSharedState>,
    shutdown_rx: &mut watch::Receiver<bool>,
    reconnect_rx: &mut watch::Receiver<u64>,
) -> SessionOutcome {
    shared.connect_attempts.fetch_add(1, Ordering::AcqRel);
    shared.set_state(WorkerState::Connecting);
    shared.set_active_session(None);

    let material_snapshot = config.tls.material().current_material_snapshot();
    if material_snapshot.is_expired_now() {
        shared.set_last_close_reason(CloseReason::CertRevoked);
        return SessionOutcome {
            was_activated: false,
            close_reason: Some(CloseReason::CertRevoked),
        };
    }

    let control_connector = match config
        .tls
        .build_connector_with_snapshot(ChannelKind::Control, Arc::clone(&material_snapshot))
    {
        Ok(c) => c,
        Err(_) => {
            return SessionOutcome {
                was_activated: false,
                close_reason: Some(CloseReason::CertRevoked),
            };
        }
    };
    let data_connector = match config
        .tls
        .build_connector_with_snapshot(ChannelKind::Data, Arc::clone(&material_snapshot))
    {
        Ok(c) => c,
        Err(_) => {
            return SessionOutcome {
                was_activated: false,
                close_reason: Some(CloseReason::CertRevoked),
            };
        }
    };

    let hs_timeout = config.transport.handshake_timeout;
    let server_name = config.tls.server_name().clone();

    let (ctrl_driver, master_ctrl_id) = match connect_channel(
        config.master_control_addr,
        &control_connector,
        server_name.clone(),
        ChannelKind::Control,
        expected_master_env,
        local_revocations,
        &config.transport,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let reason = classify_connect_error(&err);
            if let Some(r) = reason {
                shared.set_last_close_reason(r);
            }
            return SessionOutcome {
                was_activated: false,
                close_reason: reason,
            };
        }
    };

    let (ctrl_handle, _ctrl_inbound) = ctrl_driver.into_parts();
    let session_id = SessionId::generate();
    let limits = config.transport.protocol;
    let ctrl_bind = ControlFrame::SessionBind {
        session_id: session_id.as_str().to_string(),
        channel: ChannelKind::Control,
        declared_node_id: config.node_id.clone(),
        route_version: config.route_version,
        routes: config.routes.clone(),
        max_data_streams: config.max_concurrent_requests as u32,
        max_frame_bytes: limits.max_frame_bytes as u32,
    };

    // High #5：先完成控制通道绑定流写出与刷新，保证控制预留先于业务通道到达 Master。
    let mut ctrl_stream = match ctrl_handle.open_stream(hs_timeout).await {
        Ok(s) => s,
        Err(_) => {
            let _ = ctrl_handle.close().await;
            return SessionOutcome {
                was_activated: false,
                close_reason: None,
            };
        }
    };
    if write_control_frame_timeout(&mut ctrl_stream, &ctrl_bind, &limits, hs_timeout)
        .await
        .is_err()
        || ctrl_stream.flush().await.is_err()
    {
        let _ = ctrl_handle.close().await;
        return SessionOutcome {
            was_activated: false,
            close_reason: None,
        };
    }

    let (data_driver, master_data_id) = match connect_channel(
        config.master_data_addr,
        &data_connector,
        server_name,
        ChannelKind::Data,
        expected_master_env,
        local_revocations,
        &config.transport,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let _ = ctrl_handle.close().await;
            let reason = classify_connect_error(&err);
            if let Some(r) = reason {
                shared.set_last_close_reason(r);
            }
            return SessionOutcome {
                was_activated: false,
                close_reason: reason,
            };
        }
    };
    let (data_handle, mut data_inbound) = data_driver.into_parts();

    // High #3：强制核对控制通道与业务通道连接的 Master 权威身份完全一致。
    if master_ctrl_id.node_id != master_data_id.node_id
        || master_ctrl_id.cert_sha256 != master_data_id.cert_sha256
    {
        teardown_drivers(
            &ctrl_handle,
            &data_handle,
            config.transport.control.close_grace,
            true,
        )
        .await;
        return SessionOutcome {
            was_activated: false,
            close_reason: Some(CloseReason::ProtocolError),
        };
    }

    let data_bind = ControlFrame::SessionBind {
        session_id: session_id.as_str().to_string(),
        channel: ChannelKind::Data,
        declared_node_id: config.node_id.clone(),
        route_version: config.route_version,
        routes: config.routes.clone(),
        max_data_streams: config.max_concurrent_requests as u32,
        max_frame_bytes: limits.max_frame_bytes as u32,
    };
    let mut data_bind_stream = match data_handle.open_stream(hs_timeout).await {
        Ok(s) => s,
        Err(_) => {
            teardown_drivers(
                &ctrl_handle,
                &data_handle,
                config.transport.control.close_grace,
                false,
            )
            .await;
            return SessionOutcome {
                was_activated: false,
                close_reason: None,
            };
        }
    };
    if write_control_frame_timeout(&mut data_bind_stream, &data_bind, &limits, hs_timeout)
        .await
        .is_err()
    {
        teardown_drivers(
            &ctrl_handle,
            &data_handle,
            config.transport.control.close_grace,
            false,
        )
        .await;
        return SessionOutcome {
            was_activated: false,
            close_reason: None,
        };
    }
    let _ = data_bind_stream.shutdown().await;
    drop(data_bind_stream);

    let activate_frame =
        match read_control_frame_timeout(&mut ctrl_stream, &limits, hs_timeout).await {
            Ok(f) => f,
            Err(_) => {
                teardown_drivers(
                    &ctrl_handle,
                    &data_handle,
                    config.transport.control.close_grace,
                    false,
                )
                .await;
                return SessionOutcome {
                    was_activated: false,
                    close_reason: None,
                };
            }
        };

    let hb_interval = match activate_frame {
        ControlFrame::SessionActivate {
            session_id: ack_sid,
            accepted_route_version,
            heartbeat_interval_ms,
            ..
        } if ack_sid == session_id.as_str() && accepted_route_version == config.route_version => {
            let server_hb = Duration::from_millis(heartbeat_interval_ms.max(20));
            config.transport.heartbeat_interval.min(server_hb)
        }
        ControlFrame::SessionClose { reason, .. } => {
            shared.set_last_close_reason(reason);
            teardown_drivers(
                &ctrl_handle,
                &data_handle,
                config.transport.control.close_grace,
                reason == CloseReason::CertRevoked,
            )
            .await;
            return SessionOutcome {
                was_activated: false,
                close_reason: Some(reason),
            };
        }
        _ => {
            teardown_drivers(
                &ctrl_handle,
                &data_handle,
                config.transport.control.close_grace,
                true,
            )
            .await;
            return SessionOutcome {
                was_activated: false,
                close_reason: Some(CloseReason::ProtocolError),
            };
        }
    };

    shared.sessions_activated.fetch_add(1, Ordering::AcqRel);
    shared.set_state(WorkerState::Active);
    shared.set_active_session(Some(session_id.clone()));

    let (gen_cancel_tx, gen_cancel_rx) = watch::channel(false);
    let (mut ctrl_read, mut ctrl_write) = tokio::io::split(ctrl_stream);

    // High #4：独立持久控制帧 reader 任务，主循环只消费 mpsc::Receiver，绝不打断分片读。
    let (inbound_ctrl_tx, mut inbound_ctrl_rx) =
        mpsc::channel::<ClusterResult<ControlFrame>>(WORKER_CONTROL_INBOUND_CAP);
    let ctrl_reader_task = tokio::spawn(async move {
        loop {
            let res = read_control_frame(&mut ctrl_read, &limits).await;
            let is_err = res.is_err();
            if inbound_ctrl_tx.send(res).await.is_err() || is_err {
                break;
            }
        }
    });

    let request_permits = Arc::new(Semaphore::new(config.max_concurrent_requests));
    let mut inflight_tasks: JoinSet<()> = JoinSet::new();

    let mut hb_ticker = tokio::time::interval(hb_interval);
    hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    hb_ticker.tick().await;

    // 双方证书到期计时器（High #3 & High #B）：分段睡眠并在唤醒时二次核对真实 Unix 时间戳，未到期续睡、真到期准时强断。
    let worker_not_after = material_snapshot.not_after_unix();
    let master_not_after = master_ctrl_id.not_after_unix;
    let mut cert_expiry_deadline = match evaluate_cert_expiry_tick(
        current_unix_secs(),
        worker_not_after,
        master_not_after,
        MAX_CERT_EXPIRY_STEP_SECS,
    ) {
        Some(wait) => Instant::now() + wait,
        None => Instant::now(),
    };
    let mut rev_rx_opt = local_revocations.map(RevocationReader::subscribe);

    let hb_timeout = config.transport.heartbeat_timeout;
    let hb_miss_limit = config.transport.heartbeat_miss_limit;
    let mut next_nonce: u64 = 1;
    let mut pending_hb_nonce: Option<(u64, Instant)> = None;
    let mut consecutive_misses: u32 = 0;
    let mut close_reason: Option<CloseReason> = None;
    let mut abort_immediately = false;

    loop {
        while inflight_tasks.try_join_next().is_some() {}

        let hb_deadline_fut = async {
            match pending_hb_nonce {
                Some((_, deadline)) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        let rev_changed_fut = async {
            match rev_rx_opt.as_mut() {
                Some(rx) => {
                    let _ = rx.changed().await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            _ = wait_bool_true(shutdown_rx) => {
                close_reason = Some(CloseReason::GracefulShutdown);
                let _ = write_control_frame_timeout(
                    &mut ctrl_write,
                    &ControlFrame::SessionClose {
                        session_id: session_id.as_str().to_string(),
                        reason: CloseReason::GracefulShutdown,
                    },
                    &limits,
                    hb_timeout.min(Duration::from_millis(500)),
                ).await;
                break;
            }
            _ = wait_u64_changed(reconnect_rx) => {
                close_reason = Some(CloseReason::GracefulShutdown);
                let _ = write_control_frame_timeout(
                    &mut ctrl_write,
                    &ControlFrame::SessionClose {
                        session_id: session_id.as_str().to_string(),
                        reason: CloseReason::GracefulShutdown,
                    },
                    &limits,
                    hb_timeout.min(Duration::from_millis(300)),
                ).await;
                break;
            }
            _ = tokio::time::sleep_until(cert_expiry_deadline) => {
                let now_unix = current_unix_secs();
                if material_snapshot.is_expired_now() {
                    close_reason = Some(CloseReason::CertRevoked);
                    abort_immediately = true;
                    break;
                }
                match evaluate_cert_expiry_tick(
                    now_unix,
                    worker_not_after,
                    master_not_after,
                    MAX_CERT_EXPIRY_STEP_SECS,
                ) {
                    Some(next_wait) => {
                        cert_expiry_deadline = Instant::now() + next_wait;
                    }
                    None => {
                        close_reason = Some(CloseReason::CertRevoked);
                        abort_immediately = true;
                        break;
                    }
                }
            }
            _ = rev_changed_fut => {
                if is_master_revoked(local_revocations, &master_ctrl_id) {
                    close_reason = Some(CloseReason::CertRevoked);
                    abort_immediately = true;
                    break;
                }
            }
            _ = hb_deadline_fut => {
                pending_hb_nonce = None;
                consecutive_misses = consecutive_misses.saturating_add(1);
                if consecutive_misses >= hb_miss_limit {
                    close_reason = Some(CloseReason::HeartbeatTimeout);
                    abort_immediately = true;
                    break;
                }
            }
            _ = hb_ticker.tick() => {
                if pending_hb_nonce.is_none() {
                    let nonce = next_nonce;
                    next_nonce = next_nonce.wrapping_add(1).max(1);
                    let hb = ControlFrame::Heartbeat {
                        session_id: session_id.as_str().to_string(),
                        nonce,
                        observed_inflight: shared.active_inflight.load(Ordering::Acquire) as u32,
                        cpu_milli: None,
                    };
                    if write_control_frame_timeout(&mut ctrl_write, &hb, &limits, hb_timeout)
                        .await
                        .is_err()
                    {
                        close_reason = Some(CloseReason::HeartbeatTimeout);
                        abort_immediately = true;
                        break;
                    }
                    shared.heartbeats_sent.fetch_add(1, Ordering::AcqRel);
                    pending_hb_nonce = Some((nonce, Instant::now() + hb_timeout));
                }
            }
            ctrl_opt = inbound_ctrl_rx.recv() => {
                let Some(ctrl_res) = ctrl_opt else {
                    break;
                };
                match ctrl_res {
                    Ok(ControlFrame::HeartbeatAck { session_id: sid, nonce }) => {
                        if sid == session_id.as_str() {
                            if let Some((expected, _)) = pending_hb_nonce {
                                if nonce == expected {
                                    pending_hb_nonce = None;
                                    consecutive_misses = 0;
                                    shared.heartbeat_acks.fetch_add(1, Ordering::AcqRel);
                                }
                            }
                        }
                    }
                    Ok(ControlFrame::DrainNode { session_id: sid, .. }) => {
                        if sid == session_id.as_str() {
                            shared.set_state(WorkerState::Draining);
                        }
                    }
                    Ok(ControlFrame::ResumeNode { session_id: sid }) => {
                        if sid == session_id.as_str() {
                            shared.set_state(WorkerState::Active);
                        }
                    }
                    Ok(ControlFrame::SessionClose { session_id: sid, reason }) => {
                        if sid == session_id.as_str() {
                            close_reason = Some(reason);
                            if reason == CloseReason::CertRevoked {
                                abort_immediately = true;
                            }
                        }
                        break;
                    }
                    Ok(_) | Err(_) => break,
                }
            }
            inbound_stream = data_inbound.accept_stream() => {
                match inbound_stream {
                    Some(stream) => {
                        let Ok(permit) = Arc::clone(&request_permits).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let handler_clone = Arc::clone(&handler);
                        let shared_clone = Arc::clone(&shared);
                        let sid_clone = session_id.clone();
                        let gen_cancel = gen_cancel_rx.clone();
                        let support_matrix = config.support_matrix;
                        let default_req_timeout = config.transport.default_request_timeout;
                        inflight_tasks.spawn(async move {
                            let _permit = permit;
                            handle_worker_data_stream(
                                stream,
                                sid_clone,
                                handler_clone,
                                shared_clone,
                                limits,
                                support_matrix,
                                default_req_timeout,
                                gen_cancel,
                            )
                            .await;
                        });
                    }
                    None => break,
                }
            }
        }
    }

    ctrl_reader_task.abort();
    let _ = ctrl_reader_task.await;
    let _ = gen_cancel_tx.send_replace(true);
    let _ = ctrl_write.shutdown().await;
    shared.set_active_session(None);
    if let Some(reason) = close_reason {
        shared.set_last_close_reason(reason);
    }

    let task_grace = config
        .transport
        .data
        .close_grace
        .min(Duration::from_secs(2));
    if abort_immediately {
        ctrl_handle.abort_immediately();
        data_handle.abort_immediately();
    } else {
        ctrl_handle.trigger_close();
        data_handle.trigger_close();
    }

    let _ = tokio::time::timeout(task_grace, async {
        while inflight_tasks.join_next().await.is_some() {}
    })
    .await;
    inflight_tasks.abort_all();
    while inflight_tasks.join_next().await.is_some() {}

    teardown_drivers(&ctrl_handle, &data_handle, task_grace, abort_immediately).await;

    SessionOutcome {
        was_activated: true,
        close_reason,
    }
}

fn is_master_revoked(reader: Option<&RevocationReader>, master_id: &NodeIdentity) -> bool {
    match reader {
        Some(r) => r.check_identity(master_id).is_err(),
        None => false,
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 核对双方证书到期时间（High #B）：
/// - 已到达或超过 `min(worker_not_after, master_not_after)` 返回 `None`（立刻强断）；
/// - 尚未到期返回下一轮有界睡眠步长 `Some(wait)`（封顶 `max_step_secs` 防止长寿命证书被误断或时钟溢出）。
pub(crate) fn evaluate_cert_expiry_tick(
    now_unix: i64,
    worker_not_after: i64,
    master_not_after: i64,
    max_step_secs: u64,
) -> Option<Duration> {
    let earliest = worker_not_after.min(master_not_after);
    if now_unix >= earliest {
        return None;
    }
    let remaining_secs = (earliest - now_unix) as u64;
    let step = remaining_secs.min(max_step_secs.max(1));
    Some(Duration::from_secs(step))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_expiry_tick_never_fires_early_and_triggers_exactly_at_expiry() {
        // 剩余 10 秒、步长上限 3 秒：前几轮均返回下一段步长，绝不提前误断
        assert_eq!(
            evaluate_cert_expiry_tick(100, 110, 200, 3),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            evaluate_cert_expiry_tick(108, 110, 200, 3),
            Some(Duration::from_secs(2))
        );
        // 到达或超过任一方 not_after 时准时返回 None 触发强断
        assert_eq!(evaluate_cert_expiry_tick(110, 110, 200, 3), None);
        assert_eq!(evaluate_cert_expiry_tick(111, 110, 200, 3), None);
        assert_eq!(evaluate_cert_expiry_tick(150, 300, 150, 3), None);
    }
}
