use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use yamux::Mode;

use crate::config::ClusterTransportConfig;
use crate::directory::{
    ActivatedSession, ChannelRegistration, PairOutcome, SessionEpoch, SessionId, SessionTeardown,
};
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, verify_accepted_worker_tls};
use crate::master::runtime::MasterRuntimeInner;
use crate::protocol::{CloseReason, ControlFrame, read_control_frame};
use crate::transport::{YamuxDriver, read_control_frame_timeout, write_control_frame_timeout};

const CONTROL_OUTBOUND_QUEUE_CAP: usize = 32;
const CONTROL_INBOUND_QUEUE_CAP: usize = 16;

pub(crate) async fn run_accept_loop(
    listener: Arc<TcpListener>,
    acceptor: TlsAcceptor,
    channel: ChannelKind,
    accept_permits: Arc<Semaphore>,
    inner: Arc<MasterRuntimeInner>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            biased;
            _ = wait_flag(&mut shutdown_rx) => break,
            res = listener.accept() => res,
        };
        let Ok((stream, _peer_addr)) = accepted else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };

        // 每个通道使用独立的接入信号量预算（H7）：满额时直接丢弃连接而非无限派生任务。
        let Ok(permit) = Arc::clone(&accept_permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };

        match channel {
            ChannelKind::Control => {
                inner
                    .metrics
                    .control_accepted
                    .fetch_add(1, Ordering::AcqRel);
            }
            ChannelKind::Data => {
                inner.metrics.data_accepted.fetch_add(1, Ordering::AcqRel);
            }
        }

        let acceptor_clone = acceptor.clone();
        let inner_clone = Arc::clone(&inner);
        let child_shutdown = shutdown_rx.clone();
        inner.spawn_tracked(async move {
            let _permit = permit;
            match channel {
                ChannelKind::Control => {
                    handle_control_connection(stream, acceptor_clone, inner_clone, child_shutdown)
                        .await;
                }
                ChannelKind::Data => {
                    handle_data_connection(stream, acceptor_clone, inner_clone, child_shutdown)
                        .await;
                }
            }
        });
    }
}

pub(crate) async fn run_reaper_loop(
    inner: Arc<MasterRuntimeInner>,
    reap_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(reap_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut rev_rx = inner.revocation_hub.subscribe();
    loop {
        tokio::select! {
            biased;
            _ = wait_flag(&mut shutdown_rx) => break,
            changed = rev_rx.changed() => {
                if changed.is_ok() {
                    reap_once(&inner);
                }
            }
            _ = ticker.tick() => {
                reap_once(&inner);
            }
        }
    }
}

fn reap_once(inner: &Arc<MasterRuntimeInner>) {
    // 实时核查 Master 自身证书快照与各 Worker 证书有效期/吊销状态（High #3）。
    let master_valid = !inner
        .tls_material
        .current_material_snapshot()
        .is_expired_now();
    let expired = inner.directory.reap_expired_with_master_valid(master_valid);
    if !expired.is_empty() {
        spawn_teardowns(inner, expired, inner.transport.control.close_grace);
    }
}

async fn handle_control_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    inner: Arc<MasterRuntimeInner>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if inner.transport.tcp_nodelay {
        let _ = tcp.set_nodelay(true);
    }
    let hs_timeout = inner.transport.handshake_timeout;
    let tls_stream = tokio::select! {
        biased;
        _ = wait_flag(&mut shutdown_rx) => return,
        res = tokio::time::timeout(hs_timeout, acceptor.accept(tcp)) => match res {
            Ok(Ok(s)) => s,
            _ => return,
        }
    };

    let identity = match verify_accepted_worker_tls(
        tls_stream.get_ref().1,
        ChannelKind::Control,
        Some(inner.expected_environment.as_str()),
        inner.directory.revocations(),
    ) {
        Ok(id) => id,
        Err(_) => return,
    };

    let driver = match YamuxDriver::spawn(
        tls_stream,
        Mode::Server,
        ChannelKind::Control,
        &inner.transport.control,
    ) {
        Ok(d) => d,
        Err(_) => return,
    };
    let (handle, mut inbound) = driver.into_parts();

    let mut ctrl_stream = tokio::select! {
        biased;
        _ = wait_flag(&mut shutdown_rx) => {
            handle.abort_immediately();
            return;
        }
        res = tokio::time::timeout(hs_timeout, inbound.accept_stream()) => match res {
            Ok(Some(s)) => s,
            _ => {
                let _ = handle.close().await;
                return;
            }
        }
    };

    let bind_frame = tokio::select! {
        biased;
        _ = wait_flag(&mut shutdown_rx) => {
            handle.abort_immediately();
            return;
        }
        res = read_control_frame_timeout(&mut ctrl_stream, &inner.transport.protocol, hs_timeout) => {
            match res {
                Ok(f) => f,
                Err(_) => {
                    let _ = handle.close().await;
                    return;
                }
            }
        }
    };

    let (session_id, route_version, routes, max_data_streams, max_frame_bytes) = match &bind_frame {
        ControlFrame::SessionBind {
            session_id,
            channel: ChannelKind::Control,
            route_version,
            routes,
            max_data_streams,
            max_frame_bytes,
            ..
        } => {
            if bind_frame.verify_bind_identity(&identity).is_err() {
                let _ = handle.close().await;
                return;
            }
            let Ok(sid) = SessionId::new(session_id.clone()) else {
                let _ = handle.close().await;
                return;
            };
            (
                sid,
                *route_version,
                routes.clone(),
                *max_data_streams,
                *max_frame_bytes,
            )
        }
        _ => {
            let _ = handle.close().await;
            return;
        }
    };

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlFrame>(CONTROL_OUTBOUND_QUEUE_CAP);
    let registration = ChannelRegistration {
        session_id: session_id.clone(),
        identity: identity.clone(),
        channel: ChannelKind::Control,
        route_version,
        routes,
        max_data_streams: max_data_streams.min(inner.transport.data.max_num_streams as u32),
        max_frame_bytes: max_frame_bytes.min(inner.transport.protocol.max_frame_bytes as u32),
        handle: handle.clone(),
        control_tx: Some(ctrl_tx),
    };

    let (session_epoch, mut cancel_rx): (SessionEpoch, watch::Receiver<bool>) =
        match inner.directory.register_channel(registration) {
            Ok(PairOutcome::Pending {
                session_epoch,
                cancel_rx,
                ..
            }) => (session_epoch, cancel_rx),
            _ => {
                let _ = handle.close().await;
                return;
            }
        };

    let (mut read_half, mut write_half) = tokio::io::split(ctrl_stream);
    let limits = inner.transport.protocol;

    // 独立持久 reader 任务：确保分片控制帧永不被 select! 取消丢字节（High #4）。
    let (inbound_tx, mut inbound_rx) =
        mpsc::channel::<ClusterResult<ControlFrame>>(CONTROL_INBOUND_QUEUE_CAP);
    let reader_task = tokio::spawn(async move {
        loop {
            let res = read_control_frame(&mut read_half, &limits).await;
            let is_err = res.is_err();
            if inbound_tx.send(res).await.is_err() || is_err {
                break;
            }
        }
    });

    let write_timeout = inner.transport.heartbeat_timeout;
    let mut close_reason = CloseReason::ProtocolError;
    let mut abort_on_exit = false;

    loop {
        tokio::select! {
            biased;
            _ = wait_flag(&mut cancel_rx) => {
                close_reason = CloseReason::GracefulShutdown;
                break;
            }
            _ = wait_flag(&mut shutdown_rx) => {
                close_reason = CloseReason::GracefulShutdown;
                let _ = write_control_frame_timeout(
                    &mut write_half,
                    &ControlFrame::SessionClose {
                        session_id: session_id.as_str().to_string(),
                        reason: CloseReason::GracefulShutdown,
                    },
                    &limits,
                    write_timeout.min(Duration::from_millis(500)),
                ).await;
                break;
            }
            outbound = ctrl_rx.recv() => {
                let Some(frame) = outbound else {
                    break;
                };
                let is_activate = matches!(frame, ControlFrame::SessionActivate { .. });
                let is_close = matches!(frame, ControlFrame::SessionClose { .. });
                if write_control_frame_timeout(&mut write_half, &frame, &limits, write_timeout)
                    .await
                    .is_err()
                {
                    abort_on_exit = true;
                    break;
                }
                if is_activate {
                    // 严格先成功写出并刷新 SessionActivate 后，再晋升为 Active 开放调度（High #8）。
                    if write_half.flush().await.is_err() {
                        abort_on_exit = true;
                        break;
                    }
                    match inner.directory.confirm_activated(
                        &identity.node_id,
                        &session_id,
                        session_epoch,
                    ) {
                        Ok(superseded) => {
                            spawn_teardowns(
                                &inner,
                                superseded,
                                inner.transport.control.close_grace,
                            );
                        }
                        Err(_) => {
                            abort_on_exit = true;
                            break;
                        }
                    }
                }
                if is_close {
                    close_reason = CloseReason::GracefulShutdown;
                    break;
                }
            }
            inbound_opt = inbound_rx.recv() => {
                let Some(inbound_res) = inbound_opt else {
                    break;
                };
                match inbound_res {
                    Ok(ControlFrame::Heartbeat {
                        session_id: frame_sid,
                        nonce,
                        observed_inflight,
                        cpu_milli,
                    }) => {
                        if frame_sid != session_id.as_str() {
                            close_reason = CloseReason::ProtocolError;
                            abort_on_exit = true;
                            break;
                        }
                        if inner.tls_material.current_material_snapshot().is_expired_now() {
                            close_reason = CloseReason::CertRevoked;
                            abort_on_exit = true;
                            break;
                        }
                        match inner.directory.on_heartbeat(
                            &identity.node_id,
                            &session_id,
                            session_epoch,
                            observed_inflight,
                            cpu_milli,
                        ) {
                            Ok(()) => {
                                let ack = ControlFrame::HeartbeatAck {
                                    session_id: frame_sid,
                                    nonce,
                                };
                                if write_control_frame_timeout(
                                    &mut write_half,
                                    &ack,
                                    &limits,
                                    write_timeout,
                                ).await.is_err() {
                                    break;
                                }
                            }
                            Err(ClusterError::CertificateRevoked { .. }) => {
                                close_reason = CloseReason::CertRevoked;
                                abort_on_exit = true;
                                let _ = write_control_frame_timeout(
                                    &mut write_half,
                                    &ControlFrame::SessionClose {
                                        session_id: session_id.as_str().to_string(),
                                        reason: CloseReason::CertRevoked,
                                    },
                                    &limits,
                                    write_timeout.min(Duration::from_millis(300)),
                                ).await;
                                break;
                            }
                            Err(ClusterError::Timeout { .. }) => {
                                close_reason = CloseReason::LeaseExpired;
                                abort_on_exit = true;
                                break;
                            }
                            Err(_) => {
                                close_reason = CloseReason::Superseded;
                                break;
                            }
                        }
                    }
                    Ok(ControlFrame::SessionClose {
                        session_id: frame_sid,
                        reason,
                    }) => {
                        if frame_sid == session_id.as_str() {
                            close_reason = reason;
                        }
                        break;
                    }
                    Ok(_) | Err(_) => break,
                }
            }
        }
    }

    reader_task.abort();
    let _ = reader_task.await;
    let _ = write_half.shutdown().await;

    if let Some(teardown) = inner.directory.on_session_closed_with_abort(
        &identity.node_id,
        &session_id,
        session_epoch,
        close_reason,
        abort_on_exit,
    ) {
        teardown
            .close_all_with_grace(inner.transport.control.close_grace)
            .await;
    } else if abort_on_exit {
        handle.abort_immediately();
    } else {
        let _ = handle.close().await;
    }
}

async fn handle_data_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    inner: Arc<MasterRuntimeInner>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if inner.transport.tcp_nodelay {
        let _ = tcp.set_nodelay(true);
    }
    let hs_timeout = inner.transport.handshake_timeout;
    let tls_stream = tokio::select! {
        biased;
        _ = wait_flag(&mut shutdown_rx) => return,
        res = tokio::time::timeout(hs_timeout, acceptor.accept(tcp)) => match res {
            Ok(Ok(s)) => s,
            _ => return,
        }
    };

    let identity = match verify_accepted_worker_tls(
        tls_stream.get_ref().1,
        ChannelKind::Data,
        Some(inner.expected_environment.as_str()),
        inner.directory.revocations(),
    ) {
        Ok(id) => id,
        Err(_) => return,
    };

    let driver = match YamuxDriver::spawn(
        tls_stream,
        Mode::Server,
        ChannelKind::Data,
        &inner.transport.data,
    ) {
        Ok(d) => d,
        Err(_) => return,
    };
    let (handle, mut inbound) = driver.into_parts();

    let mut bind_stream = tokio::select! {
        biased;
        _ = wait_flag(&mut shutdown_rx) => {
            handle.abort_immediately();
            return;
        }
        res = tokio::time::timeout(hs_timeout, inbound.accept_stream()) => match res {
            Ok(Some(s)) => s,
            _ => {
                let _ = handle.close().await;
                return;
            }
        }
    };

    let bind_frame = tokio::select! {
        biased;
        _ = wait_flag(&mut shutdown_rx) => {
            handle.abort_immediately();
            return;
        }
        res = read_control_frame_timeout(&mut bind_stream, &inner.transport.protocol, hs_timeout) => {
            match res {
                Ok(f) => f,
                Err(_) => {
                    let _ = handle.close().await;
                    return;
                }
            }
        }
    };
    drop(bind_stream);

    let (session_id, route_version, routes, max_data_streams, max_frame_bytes) = match &bind_frame {
        ControlFrame::SessionBind {
            session_id,
            channel: ChannelKind::Data,
            route_version,
            routes,
            max_data_streams,
            max_frame_bytes,
            ..
        } => {
            if bind_frame.verify_bind_identity(&identity).is_err() {
                let _ = handle.close().await;
                return;
            }
            let Ok(sid) = SessionId::new(session_id.clone()) else {
                let _ = handle.close().await;
                return;
            };
            (
                sid,
                *route_version,
                routes.clone(),
                *max_data_streams,
                *max_frame_bytes,
            )
        }
        _ => {
            let _ = handle.close().await;
            return;
        }
    };

    // High #5：业务通道绝不创建 pending 槽；仅在极短窗口内等待偶发 TCP 乱序的控制预留就绪。
    let reserve_deadline = Instant::now() + hs_timeout.min(Duration::from_millis(500));
    while !inner.directory.has_pending_control(&session_id) {
        if inner.directory.is_closed()
            || *shutdown_rx.borrow()
            || Instant::now() >= reserve_deadline
        {
            let _ = handle.close().await;
            return;
        }
        let notified = inner.directory.notified_control_reserved();
        if inner.directory.has_pending_control(&session_id) {
            break;
        }
        tokio::select! {
            biased;
            _ = wait_flag(&mut shutdown_rx) => {
                handle.abort_immediately();
                return;
            }
            _ = tokio::time::sleep_until(reserve_deadline) => {
                let _ = handle.close().await;
                return;
            }
            _ = notified => {}
        }
    }

    let registration = ChannelRegistration {
        session_id: session_id.clone(),
        identity: identity.clone(),
        channel: ChannelKind::Data,
        route_version,
        routes,
        max_data_streams: max_data_streams.min(inner.transport.data.max_num_streams as u32),
        max_frame_bytes: max_frame_bytes.min(inner.transport.protocol.max_frame_bytes as u32),
        handle: handle.clone(),
        control_tx: None,
    };

    let (session_epoch, mut cancel_rx) = match inner.directory.register_channel(registration) {
        Ok(PairOutcome::ReadyToActivate { session }) => {
            enqueue_session_activate(&session, &inner.transport);
            (session.session_epoch, session.cancel_rx)
        }
        _ => {
            let _ = handle.close().await;
            return;
        }
    };

    loop {
        tokio::select! {
            biased;
            _ = wait_flag(&mut cancel_rx) => break,
            _ = wait_flag(&mut shutdown_rx) => break,
            unexpected = inbound.accept_stream() => {
                match unexpected {
                    Some(stream) => drop(stream),
                    None => break,
                }
            }
        }
    }

    if let Some(teardown) = inner.directory.on_session_closed_with_abort(
        &identity.node_id,
        &session_id,
        session_epoch,
        CloseReason::ProtocolError,
        true,
    ) {
        teardown
            .close_all_with_grace(inner.transport.data.close_grace)
            .await;
    } else {
        let _ = handle.close().await;
    }
}

pub(crate) fn enqueue_session_activate(
    session: &ActivatedSession,
    transport: &ClusterTransportConfig,
) {
    let frame = ControlFrame::SessionActivate {
        session_id: session.session_id.as_str().to_string(),
        accepted_route_version: session.route_version,
        heartbeat_interval_ms: transport.heartbeat_interval.as_millis() as u64,
        lease_ttl_ms: transport.lease_ttl.as_millis() as u64,
    };
    let _ = session.control_tx.try_send(frame);
}

pub(crate) fn spawn_teardowns(
    inner: &Arc<MasterRuntimeInner>,
    teardowns: Vec<SessionTeardown>,
    grace: Duration,
) {
    if teardowns.is_empty() {
        return;
    }
    let bounded = grace.min(Duration::from_secs(2));
    inner.spawn_tracked(async move {
        for td in teardowns {
            td.close_all_with_grace(bounded).await;
        }
    });
}

async fn wait_flag(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() || *rx.borrow() {
            return;
        }
    }
}
