use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use yamux::Mode;

use crate::config::{ClusterProtocolLimits, ClusterTransportConfig};
use crate::directory::SessionId;
use crate::error::{ClusterError, ClusterResult};
use crate::identity::{ChannelKind, NodeIdentity, RevocationReader, verify_connected_master_tls};
use crate::protocol::{
    CloseReason, DataFrame, RequestHeaderPolicy, ResponseHeaderPolicy, SupportMatrix,
    TunnelCancelReason, TunnelHeaderPolicies, encode_data_checked_with_policy, read_data_frame,
    read_data_frame_with_policy, sanitize_response_headers, write_encoded_frame,
};
use crate::transport::{ClusterStream, YamuxDriver, YamuxHandle};
use crate::worker::config::{WorkerHandler, WorkerRequestContext, WorkerTunnelRequest};
use crate::worker::session::WorkerSharedState;

const HANDLER_CANCEL_GRACE: Duration = Duration::from_millis(50);

pub(crate) async fn connect_channel(
    addr: SocketAddr,
    connector: &TlsConnector,
    server_name: ServerName<'static>,
    channel: ChannelKind,
    expected_master_env: &str,
    revocations: Option<&RevocationReader>,
    transport: &ClusterTransportConfig,
) -> ClusterResult<(YamuxDriver, NodeIdentity)> {
    let hs_timeout = transport.handshake_timeout;
    let tcp = tokio::time::timeout(hs_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "worker_tcp_connect",
            timeout: hs_timeout,
        })??;
    if transport.tcp_nodelay {
        let _ = tcp.set_nodelay(true);
    }
    let tls_stream = tokio::time::timeout(hs_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "worker_tls_handshake",
            timeout: hs_timeout,
        })?
        .map_err(|e| ClusterError::TlsHandshake(e.to_string()))?;

    let master_identity = verify_connected_master_tls(
        tls_stream.get_ref().1,
        channel,
        Some(expected_master_env),
        revocations,
    )?;
    let yamux_cfg = match channel {
        ChannelKind::Control => &transport.control,
        ChannelKind::Data => &transport.data,
    };
    let driver = YamuxDriver::spawn(tls_stream, Mode::Client, channel, yamux_cfg)?;
    Ok((driver, master_identity))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_worker_data_stream(
    mut stream: ClusterStream,
    session_id: SessionId,
    handler: Arc<dyn WorkerHandler>,
    shared: Arc<WorkerSharedState>,
    limits: ClusterProtocolLimits,
    support_matrix: SupportMatrix,
    default_req_timeout: Duration,
    mut gen_cancel_rx: watch::Receiver<bool>,
) {
    struct InflightGuard(Arc<WorkerSharedState>);
    impl Drop for InflightGuard {
        fn drop(&mut self) {
            self.0.active_inflight.fetch_sub(1, Ordering::AcqRel);
        }
    }

    shared.active_inflight.fetch_add(1, Ordering::AcqRel);
    let _inflight_guard = InflightGuard(Arc::clone(&shared));

    // Medium #2：在已建立强 mTLS 信任的 Worker 业务流解码入口，保留 Master 路由显式白名单放行的敏感头
    // （静态/动态逐跳头、Connection、trailer 与 x-kastron-* 仍由协议层永久硬禁剥离）。
    let decode_policies = TunnelHeaderPolicies {
        request: RequestHeaderPolicy::allow_all_sensitive(),
        response: ResponseHeaderPolicy::strict().with_allow_set_cookie(true),
    };
    let req_frame = match tokio::time::timeout(
        default_req_timeout,
        read_data_frame_with_policy(&mut stream, &limits, &decode_policies),
    )
    .await
    {
        Ok(Ok(f)) => f,
        _ => return,
    };

    let req = match req_frame {
        DataFrame::TunnelRequest {
            request_id,
            method,
            path,
            query,
            headers,
            body,
            caller,
            deadline_ms,
            idempotent,
        } => WorkerTunnelRequest {
            request_id,
            method,
            path,
            query,
            headers,
            body,
            caller,
            deadline_ms,
            idempotent,
        },
        _ => return,
    };

    let request_id = req.request_id;
    let remaining = Duration::from_millis(req.deadline_ms.max(1));
    let deadline = Instant::now() + remaining;

    let (mut read_half, mut write_half) = tokio::io::split(stream);

    // High #12：Worker 侧在调用业务处理前先对原始请求头执行支持矩阵校验。
    if support_matrix
        .check_raw_request(
            &req.method,
            req.headers.iter().map(|(k, v)| (k.as_str(), v.as_bytes())),
        )
        .is_err()
    {
        let reject_frame = DataFrame::TunnelResponse {
            request_id,
            status: 501,
            headers: Vec::new(),
            body: bytes::Bytes::new(),
        };
        let _ = write_worker_response(&mut write_half, &reject_frame, &limits, deadline).await;
        let _ = write_half.shutdown().await;
        return;
    }

    let (req_cancel_tx, req_cancel_rx) = watch::channel(None);
    let ctx = WorkerRequestContext::new(
        request_id,
        session_id,
        req.caller.clone(),
        deadline,
        req.idempotent,
        req_cancel_rx,
    );

    let mut handler_fut = handler.handle(ctx, req);

    let response = tokio::select! {
        biased;
        _ = wait_bool_true(&mut gen_cancel_rx) => {
            let _ = req_cancel_tx.send(Some(TunnelCancelReason::MasterShutdown));
            let _ = tokio::time::timeout(HANDLER_CANCEL_GRACE, &mut handler_fut).await;
            shared.requests_cancelled.fetch_add(1, Ordering::AcqRel);
            let _ = write_half.shutdown().await;
            return;
        }
        _ = tokio::time::sleep_until(deadline) => {
            let _ = req_cancel_tx.send(Some(TunnelCancelReason::DeadlineExceeded));
            let _ = tokio::time::timeout(HANDLER_CANCEL_GRACE, &mut handler_fut).await;
            shared.requests_cancelled.fetch_add(1, Ordering::AcqRel);
            let _ = write_half.shutdown().await;
            return;
        }
        peer_frame = read_data_frame(&mut read_half, &limits) => {
            let reason = match peer_frame {
                Ok(DataFrame::TunnelCancel { reason, .. }) => reason,
                _ => TunnelCancelReason::ClientDisconnected,
            };
            let _ = req_cancel_tx.send(Some(reason));
            let _ = tokio::time::timeout(HANDLER_CANCEL_GRACE, &mut handler_fut).await;
            shared.requests_cancelled.fetch_add(1, Ordering::AcqRel);
            let _ = write_half.shutdown().await;
            return;
        }
        resp = &mut handler_fut => resp,
    };

    // High #12：Worker 侧必须在清洗前对原始响应头执行支持矩阵校验（拒绝 101/SSE/Trailer/Upgrade）。
    let out_frame = if support_matrix
        .check_response(response.status, &response.headers)
        .is_ok()
    {
        // 响应头保留 set-cookie 交由 Master 网关按路由策略决定是否放行，同时始终剥离逐跳/content-length/x-kastron-*。
        let clean_headers = sanitize_response_headers(
            &response.headers,
            &ResponseHeaderPolicy::strict().with_allow_set_cookie(true),
        );
        DataFrame::TunnelResponse {
            request_id,
            status: response.status,
            headers: clean_headers,
            body: response.body,
        }
    } else {
        DataFrame::TunnelResponse {
            request_id,
            status: 501,
            headers: Vec::new(),
            body: bytes::Bytes::new(),
        }
    };

    match write_worker_response(&mut write_half, &out_frame, &limits, deadline).await {
        Ok(()) => {
            shared.requests_handled.fetch_add(1, Ordering::AcqRel);
        }
        Err(ClusterError::UpstreamResponseTooLarge { .. })
        | Err(ClusterError::FrameTooLarge { .. })
        | Err(ClusterError::BodyTooLarge { .. })
        | Err(ClusterError::HeadersTooLarge { .. })
        | Err(ClusterError::TooManyHeaders { .. }) => {
            // Medium #1：Worker 本地响应超出协议上限时，回写 502 错误响应供 Master 明确返回 502（不撕毁底层连接）。
            let fallback = DataFrame::TunnelResponse {
                request_id,
                status: 502,
                headers: Vec::new(),
                body: bytes::Bytes::new(),
            };
            let _ = write_worker_response(&mut write_half, &fallback, &limits, deadline).await;
        }
        Err(_) => {}
    }
    let _ = write_half.shutdown().await;
}

async fn write_worker_response<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &DataFrame,
    limits: &ClusterProtocolLimits,
    deadline: Instant,
) -> ClusterResult<()> {
    let policies = TunnelHeaderPolicies {
        response: ResponseHeaderPolicy::strict().with_allow_set_cookie(true),
        ..TunnelHeaderPolicies::default()
    };
    let encoded = encode_data_checked_with_policy(frame, limits, &policies)?;
    let write_budget = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(50));
    tokio::time::timeout(write_budget, write_encoded_frame(writer, &encoded))
        .await
        .map_err(|_| ClusterError::Timeout {
            operation: "write_worker_response",
            timeout: write_budget,
        })?
}

pub(crate) fn classify_connect_error(err: &ClusterError) -> Option<CloseReason> {
    match err {
        ClusterError::CertificateRevoked { .. } => Some(CloseReason::CertRevoked),
        ClusterError::TlsHandshake(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("revoked") || lower.contains("certificate") {
                Some(CloseReason::CertRevoked)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(crate) async fn teardown_drivers(
    ctrl: &YamuxHandle,
    data: &YamuxHandle,
    grace: Duration,
    abort_immediately: bool,
) {
    if abort_immediately {
        ctrl.abort_immediately();
        data.abort_immediately();
    } else {
        ctrl.trigger_close();
        data.trigger_close();
    }
    let _ = ctrl.close_with_grace(grace).await;
    let _ = data.close_with_grace(grace).await;
}

pub(crate) async fn wait_bool_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() || *rx.borrow() {
            return;
        }
    }
}

pub(crate) async fn wait_u64_changed(rx: &mut watch::Receiver<u64>) {
    let initial = *rx.borrow();
    loop {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *rx.borrow() != initial {
            return;
        }
    }
}
