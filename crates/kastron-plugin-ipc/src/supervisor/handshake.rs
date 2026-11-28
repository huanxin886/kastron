use std::time::Duration;

use tokio::sync::watch;

use crate::config::PluginConfig;
use crate::error::{IpcError, IpcResult};
use crate::platform::{
    LaunchSpec, ManagedSidecar, PeerAuthPolicy, SecurePipeServer, SidecarLauncher, VerifiedPeer,
    current_process_user_sid,
};
use crate::protocol::{
    CodecLimits, Frame, Hello, HelloAck, PROTOCOL_VERSION, ScopedSessionToken, SidecarBootstrap,
    TokenOperation, read_frame, write_frame,
};
use crate::supervisor::actor::{ActiveSession, LaunchMode, SessionCapabilities};

const HANDSHAKE_TERMINATE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(3);

/// 建立一次新的侧车连接与双向握手；返回 `Ok(None)` 表示握手期间收到停机信号。
pub(crate) async fn establish_session(
    mode: &mut LaunchMode,
    config: &PluginConfig,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> IpcResult<Option<ActiveSession>> {
    let deadline = tokio::time::Instant::now() + config.budgets.handshake_timeout;

    match mode {
        LaunchMode::Managed => {
            let mut pipe_server = SecurePipeServer::bind(&config.plugin_id, &config.privilege)?;
            let token = ScopedSessionToken::issue_for_handshake(
                &config.plugin_id,
                config.supervisor.session_token_ttl,
            )?;
            let bootstrap = SidecarBootstrap {
                pipe_name: pipe_server.pipe_name().to_string(),
                plugin_id: config.plugin_id.clone(),
                session_token: token.to_wire_token(),
                max_frame_bytes: config.budgets.max_frame_bytes,
                max_inflight: config.budgets.max_inflight,
                expected_host_pid: Some(std::process::id()),
            };
            let spec = LaunchSpec {
                binary: config.binary.clone(),
                privilege: config.privilege.clone(),
                resources: config.resources.clone(),
                bootstrap,
            };

            let launch_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if launch_remaining.is_zero() {
                return Err(IpcError::Timeout {
                    operation: "launch_sidecar",
                    timeout: config.budgets.handshake_timeout,
                });
            }

            // 将子进程创建与 stdin 引导投递纳入统一异步握手硬截止与停机取消边界。
            let sidecar = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return Ok(None);
                    }
                    return Err(IpcError::HandshakeFailed("shutdown watch closed".to_string()));
                }
                res = SidecarLauncher::launch_with_timeout(spec, launch_remaining) => res?,
            };
            let policy = PeerAuthPolicy::ExactPid(sidecar.pid());

            let handshake_res = accept_and_handshake(
                &mut pipe_server,
                &policy,
                &token,
                config,
                Some(&sidecar),
                shutdown_rx,
                deadline,
            )
            .await;

            match handshake_res {
                Ok(Some((peer, limits, max_inflight, capabilities))) => Ok(Some(ActiveSession {
                    sidecar: Some(sidecar),
                    peer,
                    limits,
                    max_inflight,
                    capabilities,
                })),
                Ok(None) => {
                    let _ = sidecar
                        .terminate_tree_async(HANDSHAKE_TERMINATE_CONFIRM_TIMEOUT)
                        .await;
                    Ok(None)
                }
                Err(err) => {
                    let _ = sidecar
                        .terminate_tree_async(HANDSHAKE_TERMINATE_CONFIRM_TIMEOUT)
                        .await;
                    Err(err)
                }
            }
        }
        LaunchMode::External(ext) => {
            // 严格单实例语义：首轮使用预绑定实例，重连时重新以 `first_pipe_instance(true)` 绑定。
            let mut pipe_server = match ext.pending_server.take() {
                Some(server) => server,
                None => SecurePipeServer::bind_named(ext.pipe_name.clone(), &config.privilege)?,
            };
            let policy = PeerAuthPolicy::AllowedSid(ext.allowed_sid.clone());
            let handshake_res = accept_and_handshake(
                &mut pipe_server,
                &policy,
                &ext.session_token,
                config,
                None,
                shutdown_rx,
                deadline,
            )
            .await;

            match handshake_res {
                Ok(Some((peer, limits, max_inflight, capabilities))) => Ok(Some(ActiveSession {
                    sidecar: None,
                    peer,
                    limits,
                    max_inflight,
                    capabilities,
                })),
                Ok(None) => Ok(None),
                Err(err) => Err(err),
            }
        }
    }
}

async fn accept_and_handshake(
    pipe_server: &mut SecurePipeServer,
    policy: &PeerAuthPolicy,
    token: &ScopedSessionToken,
    config: &PluginConfig,
    sidecar: Option<&ManagedSidecar>,
    shutdown_rx: &mut watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> IpcResult<Option<(VerifiedPeer, CodecLimits, usize, SessionCapabilities)>> {
    if *shutdown_rx.borrow() {
        return Ok(None);
    }
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(IpcError::Timeout {
            operation: "handshake_accept",
            timeout: config.budgets.handshake_timeout,
        });
    }

    // 单实例管道只接受一次首实例连接；一旦遭遇未授权对端抢连立即失败并交由上层销毁重绑全新随机管道。
    let mut peer = tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return Ok(None);
            }
            return Err(IpcError::HandshakeFailed("shutdown watch closed".to_string()));
        }
        exit_res = wait_optional_sidecar_exit(sidecar) => {
            let code = exit_res.unwrap_or(1);
            return Err(IpcError::SidecarUnavailable(format!(
                "sidecar exited before pipe connect (exit code {code})"
            )));
        }
        () = tokio::time::sleep_until(deadline) => {
            return Err(IpcError::Timeout {
                operation: "handshake_accept",
                timeout: config.budgets.handshake_timeout,
            });
        }
        res = pipe_server.accept_verified(policy) => res?,
    };

    let initial_limits = CodecLimits::from(&config.budgets).clamped();
    let frame_res = tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return Ok(None);
            }
            return Err(IpcError::HandshakeFailed("shutdown watch closed".to_string()));
        }
        exit_res = wait_optional_sidecar_exit(sidecar) => {
            let code = exit_res.unwrap_or(1);
            return Err(IpcError::SidecarUnavailable(format!(
                "sidecar exited during handshake (exit code {code})"
            )));
        }
        () = tokio::time::sleep_until(deadline) => {
            return Err(IpcError::Timeout {
                operation: "handshake_hello",
                timeout: config.budgets.handshake_timeout,
            });
        }
        res = read_frame(&mut peer.stream, &initial_limits) => res,
    };

    let hello: Hello = match frame_res? {
        Frame::Hello(h) => h,
        other => {
            return Err(IpcError::HandshakeFailed(format!(
                "expected Hello frame, got {:?}",
                other.frame_type()
            )));
        }
    };

    // 读出首帧后，若连接阶段未能完成内核模拟核验（如 Windows 要求先读首字节或跨账号受限），
    // 对 `AllowedSid` 与 `CurrentUser` 强制补调 `verify_impersonated_sid`，彻底绑定当前管道连接上下文。
    if !peer.impersonation_verified {
        match policy {
            PeerAuthPolicy::AllowedSid(expected_sid) => {
                peer.verify_impersonated_sid(expected_sid)?;
            }
            PeerAuthPolicy::CurrentUser => {
                let host_sid = current_process_user_sid()?;
                peer.verify_impersonated_sid(&host_sid)?;
            }
            PeerAuthPolicy::ExactPid(_) => {}
        }
    }

    if hello.protocol_version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion {
            found: hello.protocol_version,
            expected: PROTOCOL_VERSION,
        });
    }
    if hello.plugin_id != config.plugin_id {
        return Err(IpcError::TokenAudienceMismatch);
    }

    // 原子消费一次性握手令牌，防止同一令牌在重连或窃听后被重放。
    token.consume_for_handshake(&hello.session_token, &config.plugin_id)?;

    let capabilities = SessionCapabilities {
        can_invoke: token.allows_operation(TokenOperation::Invoke),
        can_ping: token.allows_operation(TokenOperation::Ping),
        can_shutdown: token.allows_operation(TokenOperation::Shutdown),
    };

    let eff_max_frame = config
        .budgets
        .max_frame_bytes
        .min(hello.max_frame_bytes as usize)
        .max(1024);
    let eff_max_inflight = config
        .budgets
        .max_inflight
        .min(hello.max_inflight as usize)
        .max(1);
    let negotiated_limits = CodecLimits {
        max_frame_bytes: eff_max_frame,
        max_headers: config.budgets.max_headers,
        max_header_bytes: config.budgets.max_header_bytes,
        max_body_bytes: config.budgets.max_body_bytes.min(eff_max_frame),
    }
    .clamped();

    let ack = Frame::HelloAck(HelloAck {
        protocol_version: PROTOCOL_VERSION,
        max_frame_bytes: u32::try_from(negotiated_limits.max_frame_bytes).unwrap_or(u32::MAX),
        max_inflight: u32::try_from(eff_max_inflight).unwrap_or(u32::MAX),
        heartbeat_interval_ms: config
            .supervisor
            .heartbeat_interval
            .as_millis()
            .min(u64::MAX as u128) as u64,
    });

    let ack_res = tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return Ok(None);
            }
            return Err(IpcError::HandshakeFailed("shutdown watch closed".to_string()));
        }
        () = tokio::time::sleep_until(deadline) => {
            return Err(IpcError::Timeout {
                operation: "handshake_ack",
                timeout: config.budgets.handshake_timeout,
            });
        }
        res = write_frame(&mut peer.stream, &ack, &negotiated_limits) => res,
    };
    ack_res?;

    Ok(Some((
        peer,
        negotiated_limits,
        eff_max_inflight,
        capabilities,
    )))
}

pub(crate) async fn wait_optional_sidecar_exit(sidecar: Option<&ManagedSidecar>) -> IpcResult<u32> {
    match sidecar {
        Some(sc) => sc.wait().await,
        None => std::future::pending::<IpcResult<u32>>().await,
    }
}
