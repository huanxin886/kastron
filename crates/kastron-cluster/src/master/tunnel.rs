use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;

use crate::config::ClusterProtocolLimits;
use crate::directory::SessionId;
use crate::error::{ClusterError, ClusterResult};
use crate::master::conn::spawn_teardowns;
use crate::master::runtime::{MasterCluster, MasterMetrics};
use crate::protocol::{
    DataFrame, RequestHeaderPolicy, ResponseHeaderPolicy, TunnelCaller, TunnelCancelReason,
    TunnelHeaderPolicies, encode_data_checked_with_policy, read_data_frame_with_policy,
    sanitize_request_headers, sanitize_response_headers, validate_headers_budget,
    write_encoded_frame,
};
use crate::transport::ClusterStream;

/// 通过 L1 有限业务隧道向 Worker 派发单次 HTTP/1.1 语义请求的输入参数。
#[derive(Clone, Debug)]
pub struct TunnelDispatchInput {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
    pub caller: Option<TunnelCaller>,
    pub timeout: Option<Duration>,
    pub target_node: Option<String>,
    pub idempotent: bool,
    pub request_headers: RequestHeaderPolicy,
    pub response_headers: ResponseHeaderPolicy,
}

impl TunnelDispatchInput {
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            query: None,
            headers: Vec::new(),
            body: Bytes::new(),
            caller: None,
            timeout: None,
            target_node: None,
            idempotent: false,
            request_headers: RequestHeaderPolicy::strict(),
            response_headers: ResponseHeaderPolicy::strict(),
        }
    }
}

/// L1 有限业务隧道返回的完整响应。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelResponse {
    pub request_id: u64,
    pub node_id: String,
    pub session_id: SessionId,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl TunnelResponse {
    /// 转换为标准 HTTP 响应三元组，按 `GET` 语义剥离冲突 `Content-Length` 并按实际体生成安全长度。
    pub fn into_http_parts(self) -> ClusterResult<(StatusCode, HeaderMap, Bytes)> {
        self.into_http_parts_for_method("GET")
    }

    /// 结合请求方法安全构造 HTTP 响应三元组（High #14）：
    /// - 强制剥离任何上游伪造的 `content-length`、`transfer-encoding`、`trailer`；
    /// - 保留全部已授权多值头（使用 `HeaderMap::append`）；
    /// - 对 `HEAD`、`204`、`304` 与 `1xx` 强制空体且不写入冲突 `Content-Length`，其余响应由网关按实际体长生成唯一 `Content-Length`。
    pub fn into_http_parts_for_method(
        self,
        request_method: &str,
    ) -> ClusterResult<(StatusCode, HeaderMap, Bytes)> {
        let status = StatusCode::from_u16(self.status).map_err(|_| {
            ClusterError::ProtocolViolation(format!(
                "invalid tunnel response status {}",
                self.status
            ))
        })?;
        let mut header_map = HeaderMap::with_capacity(self.headers.len() + 1);
        for (name, value) in self.headers {
            if name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("trailer")
            {
                continue;
            }
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                ClusterError::ProtocolViolation("invalid response header name".to_string())
            })?;
            let header_value = HeaderValue::from_str(&value).map_err(|_| {
                ClusterError::ProtocolViolation("invalid response header value".to_string())
            })?;
            header_map.append(header_name, header_value);
        }

        let must_be_bodyless = request_method.eq_ignore_ascii_case("HEAD")
            || status == StatusCode::NO_CONTENT
            || status == StatusCode::NOT_MODIFIED
            || status.is_informational();
        let body = if must_be_bodyless {
            Bytes::new()
        } else {
            if let Ok(len_val) = HeaderValue::from_str(&self.body.len().to_string()) {
                header_map.insert(header::CONTENT_LENGTH, len_val);
            }
            self.body
        };
        Ok((status, header_map, body))
    }
}

/// 取消安全写半部守卫（仅在完整写出 `TunnelRequest` 后启用，High #13）：
/// 若调用方中途 Drop `dispatch` Future，在完整帧边界后安全补发 `TunnelCancel` 并关闭流。
struct CancelOnDropGuard {
    write_half: Option<WriteHalf<ClusterStream>>,
    request_id: u64,
    limits: ClusterProtocolLimits,
    metrics: Arc<MasterMetrics>,
}

impl CancelOnDropGuard {
    fn new(
        write_half: WriteHalf<ClusterStream>,
        request_id: u64,
        limits: ClusterProtocolLimits,
        metrics: Arc<MasterMetrics>,
    ) -> Self {
        Self {
            write_half: Some(write_half),
            request_id,
            limits,
            metrics,
        }
    }

    fn disarm(&mut self) -> Option<WriteHalf<ClusterStream>> {
        self.write_half.take()
    }
}

impl Drop for CancelOnDropGuard {
    fn drop(&mut self) {
        let Some(mut write_half) = self.write_half.take() else {
            return;
        };
        self.metrics.total_cancelled.fetch_add(1, Ordering::AcqRel);
        self.metrics.total_failed.fetch_add(1, Ordering::AcqRel);
        let frame = DataFrame::TunnelCancel {
            request_id: self.request_id,
            reason: TunnelCancelReason::ClientDisconnected,
        };
        let encoded =
            encode_data_checked_with_policy(&frame, &self.limits, &TunnelHeaderPolicies::default());
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Ok(bytes) = encoded {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        write_encoded_frame(&mut write_half, &bytes),
                    )
                    .await;
                }
                let _ = write_half.shutdown().await;
            });
        }
    }
}

impl MasterCluster {
    /// 通过 L1 有限请求/响应业务隧道向健康活跃 Worker 派发请求。
    pub async fn dispatch(&self, input: TunnelDispatchInput) -> ClusterResult<TunnelResponse> {
        let request_timeout = input
            .timeout
            .unwrap_or(self.inner.transport.default_request_timeout);
        if request_timeout.is_zero() {
            return Err(ClusterError::Timeout {
                operation: "tunnel_request",
                timeout: request_timeout,
            });
        }
        let overall_deadline = Instant::now() + request_timeout;
        let permit = self.try_acquire_global_inflight()?;
        self.dispatch_with_permit(input, permit, overall_deadline, request_timeout)
            .await
    }

    pub(crate) fn try_acquire_global_inflight(&self) -> ClusterResult<OwnedSemaphorePermit> {
        match Arc::clone(&self.inner.global_inflight).try_acquire_owned() {
            Ok(p) => Ok(p),
            Err(_) => {
                self.inner
                    .metrics
                    .total_overloaded
                    .fetch_add(1, Ordering::AcqRel);
                Err(ClusterError::Overloaded {
                    retry_after: Some(Duration::from_secs(1)),
                })
            }
        }
    }

    pub(crate) async fn dispatch_with_permit(
        &self,
        input: TunnelDispatchInput,
        _global_permit: OwnedSemaphorePermit,
        overall_deadline: Instant,
        request_timeout: Duration,
    ) -> ClusterResult<TunnelResponse> {
        if self.is_shutting_down() {
            return Err(ClusterError::NodeUnavailable {
                retry_after: Some(Duration::from_secs(1)),
                reason: "master cluster is shutting down".to_string(),
            });
        }
        if self
            .inner
            .tls_material
            .current_material_snapshot()
            .is_expired_now()
        {
            return Err(ClusterError::CertificateRevoked {
                reason: "master server certificate is expired".to_string(),
            });
        }

        // 1. 清洗前先在原始请求头上执行支持矩阵检查（High #12）。
        self.inner.support_matrix.check_raw_request(
            &input.method,
            input
                .headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_bytes())),
        )?;

        // 2. 方向化请求头清洗（Critical #2：默认强剥离敏感凭据）与硬预算预检。
        let base_limits = self.inner.transport.protocol.clamped();
        let clean_headers = sanitize_request_headers(&input.headers, &input.request_headers);
        validate_headers_budget(&clean_headers, &base_limits)?;
        if input.body.len() > base_limits.max_body_bytes {
            return Err(ClusterError::BodyTooLarge {
                size: input.body.len(),
                max: base_limits.max_body_bytes,
            });
        }

        self.inner
            .metrics
            .total_dispatched
            .fetch_add(1, Ordering::AcqRel);

        let mut lease = match self.inner.directory.select_for_dispatch(
            &input.method,
            &input.path,
            input.target_node.as_deref(),
        ) {
            Ok(l) => l,
            Err(err) => {
                if matches!(err, ClusterError::Overloaded { .. }) {
                    self.inner
                        .metrics
                        .total_overloaded
                        .fetch_add(1, Ordering::AcqRel);
                } else {
                    self.inner
                        .metrics
                        .total_failed
                        .fetch_add(1, Ordering::AcqRel);
                }
                return Err(err);
            }
        };

        if let Err(err) = lease.check_usable() {
            lease.record_failure();
            self.inner
                .metrics
                .total_failed
                .fetch_add(1, Ordering::AcqRel);
            return Err(err);
        }

        let remaining_for_open = overall_deadline.saturating_duration_since(Instant::now());
        if remaining_for_open.is_zero() {
            lease.record_failure();
            self.inner
                .metrics
                .total_failed
                .fetch_add(1, Ordering::AcqRel);
            return Err(ClusterError::Timeout {
                operation: "yamux_open_stream",
                timeout: request_timeout,
            });
        }
        let open_budget = self
            .inner
            .transport
            .data
            .open_timeout
            .min(remaining_for_open);

        let data_handle = lease.data_handle().clone();
        let stream = tokio::select! {
            biased;
            _ = lease.wait_cancelled() => {
                lease.record_failure();
                self.inner.metrics.total_failed.fetch_add(1, Ordering::AcqRel);
                return Err(match lease.check_usable() {
                    Err(err) => err,
                    Ok(()) => ClusterError::ConnectionClosed,
                });
            }
            open_res = data_handle.open_stream(open_budget) => {
                match open_res {
                    Ok(s) => s,
                    Err(err) => {
                        if matches!(err, ClusterError::Overloaded { .. }) {
                            lease.record_failure();
                            self.inner.metrics.total_overloaded.fetch_add(1, Ordering::AcqRel);
                        } else {
                            let consec = lease.record_transport_failure();
                            self.maybe_evict_half_open(&lease, consec);
                            self.inner.metrics.total_failed.fetch_add(1, Ordering::AcqRel);
                        }
                        return Err(err);
                    }
                }
            }
        };

        // 开流返回后再次复核热吊销与中止标志（High #1）。
        if let Err(err) = lease.check_usable() {
            drop(stream);
            lease.record_failure();
            self.inner
                .metrics
                .total_failed
                .fetch_add(1, Ordering::AcqRel);
            return Err(err);
        }

        let remaining_after_open = overall_deadline.saturating_duration_since(Instant::now());
        if remaining_after_open.is_zero() {
            drop(stream);
            let consec = lease.record_transport_failure();
            self.maybe_evict_half_open(&lease, consec);
            self.inner
                .metrics
                .total_failed
                .fetch_add(1, Ordering::AcqRel);
            return Err(ClusterError::Timeout {
                operation: "tunnel_request",
                timeout: request_timeout,
            });
        }

        let effective_limits = ClusterProtocolLimits {
            max_frame_bytes: base_limits
                .max_frame_bytes
                .min(lease.max_frame_bytes() as usize),
            ..base_limits
        }
        .clamped();
        let policies = TunnelHeaderPolicies {
            request: input.request_headers,
            response: input.response_headers,
        };

        let request_id = self
            .inner
            .metrics
            .next_request_id
            .fetch_add(1, Ordering::Relaxed);
        let deadline_ms = remaining_after_open.as_millis().clamp(1, u64::MAX as u128) as u64;
        let req_frame = DataFrame::TunnelRequest {
            request_id,
            method: input.method,
            path: input.path,
            query: input.query,
            headers: clean_headers,
            body: input.body,
            caller: input.caller,
            deadline_ms,
            idempotent: input.idempotent,
        };

        let encoded_req =
            match encode_data_checked_with_policy(&req_frame, &effective_limits, &policies) {
                Ok(bytes) => bytes,
                Err(err) => {
                    drop(stream);
                    lease.record_success();
                    self.inner
                        .metrics
                        .total_failed
                        .fetch_add(1, Ordering::AcqRel);
                    return Err(err);
                }
            };

        let (mut read_half, mut write_half) = tokio::io::split(stream);

        // 写出请求帧期间发生错误或超时：直接 drop 流中止，绝不在半帧后追加 TunnelCancel（High #13），
        // 且绝不自动重试已开始写往网络的请求！
        let write_result = tokio::select! {
            biased;
            _ = lease.wait_cancelled() => {
                Err(match lease.check_usable() {
                    Err(e) => e,
                    Ok(()) => ClusterError::ConnectionClosed,
                })
            }
            _ = tokio::time::sleep_until(overall_deadline) => {
                Err(ClusterError::Timeout {
                    operation: "write_tunnel_request",
                    timeout: request_timeout,
                })
            }
            res = write_encoded_frame(&mut write_half, &encoded_req) => res,
        };

        if let Err(err) = write_result {
            drop(write_half);
            drop(read_half);
            let consec = lease.record_transport_failure();
            self.maybe_evict_half_open(&lease, consec);
            self.inner
                .metrics
                .total_failed
                .fetch_add(1, Ordering::AcqRel);
            return Err(err);
        }

        // 仅在完整写出 TunnelRequest 后挂上 Drop 取消守卫（High #13）。
        let mut cancel_guard = CancelOnDropGuard::new(
            write_half,
            request_id,
            effective_limits,
            Arc::clone(&self.inner.metrics),
        );

        let response_frame = tokio::select! {
            biased;
            _ = lease.wait_cancelled() => {
                if let Some(mut wh) = cancel_guard.disarm() {
                    let reason = if self.is_shutting_down() {
                        TunnelCancelReason::MasterShutdown
                    } else {
                        TunnelCancelReason::NodeDraining
                    };
                    let _ = send_cancel_and_close(&mut wh, request_id, reason, &effective_limits).await;
                }
                self.inner.metrics.total_cancelled.fetch_add(1, Ordering::AcqRel);
                self.inner.metrics.total_failed.fetch_add(1, Ordering::AcqRel);
                lease.record_failure();
                return Err(match lease.check_usable() {
                    Err(err) => err,
                    Ok(()) => ClusterError::Cancelled {
                        request_id,
                        reason: TunnelCancelReason::MasterShutdown,
                    },
                });
            }
            _ = tokio::time::sleep_until(overall_deadline) => {
                if let Some(mut wh) = cancel_guard.disarm() {
                    let _ = send_cancel_and_close(
                        &mut wh,
                        request_id,
                        TunnelCancelReason::DeadlineExceeded,
                        &effective_limits,
                    ).await;
                }
                self.inner.metrics.total_cancelled.fetch_add(1, Ordering::AcqRel);
                self.inner.metrics.total_failed.fetch_add(1, Ordering::AcqRel);
                let consec = lease.record_transport_failure();
                self.maybe_evict_half_open(&lease, consec);
                return Err(ClusterError::Timeout {
                    operation: "tunnel_response",
                    timeout: request_timeout,
                });
            }
            read_res = read_data_frame_with_policy(&mut read_half, &effective_limits, &policies) => read_res,
        };

        if let Some(mut wh) = cancel_guard.disarm() {
            let _ = wh.shutdown().await;
        }

        // 交付响应前最后一次核查热吊销与双方证书有效期，绝不在安全吊销后吐出延迟响应（High #1/#3）。
        if let Err(err) = lease.check_usable() {
            lease.record_failure();
            self.inner
                .metrics
                .total_failed
                .fetch_add(1, Ordering::AcqRel);
            return Err(err);
        }
        if self
            .inner
            .tls_material
            .current_material_snapshot()
            .is_expired_now()
        {
            lease.record_failure();
            self.inner
                .metrics
                .total_failed
                .fetch_add(1, Ordering::AcqRel);
            return Err(ClusterError::CertificateRevoked {
                reason: "master server certificate expired during request".to_string(),
            });
        }

        match response_frame {
            Ok(DataFrame::TunnelResponse {
                request_id: resp_req_id,
                status,
                headers,
                body,
            }) => {
                if resp_req_id != request_id {
                    lease.record_failure();
                    self.inner
                        .metrics
                        .total_failed
                        .fetch_add(1, Ordering::AcqRel);
                    return Err(ClusterError::ProtocolViolation(format!(
                        "mismatched response request_id: expected {request_id}, got {resp_req_id}"
                    )));
                }
                if let Err(err) = self.inner.support_matrix.check_response(status, &headers) {
                    lease.record_failure();
                    self.inner
                        .metrics
                        .total_failed
                        .fetch_add(1, Ordering::AcqRel);
                    return Err(err);
                }
                let sanitized = sanitize_response_headers(&headers, &policies.response);
                let node_id = lease.node_id().to_string();
                let session_id = lease.session_id().clone();
                lease.record_success();
                self.inner
                    .metrics
                    .total_succeeded
                    .fetch_add(1, Ordering::AcqRel);
                Ok(TunnelResponse {
                    request_id,
                    node_id,
                    session_id,
                    status,
                    headers: sanitized,
                    body,
                })
            }
            Ok(DataFrame::TunnelCancel { reason, .. }) => {
                lease.record_failure();
                self.inner
                    .metrics
                    .total_cancelled
                    .fetch_add(1, Ordering::AcqRel);
                self.inner
                    .metrics
                    .total_failed
                    .fetch_add(1, Ordering::AcqRel);
                Err(ClusterError::Cancelled { request_id, reason })
            }
            Ok(DataFrame::TunnelRequest { .. }) => {
                lease.record_failure();
                self.inner
                    .metrics
                    .total_failed
                    .fetch_add(1, Ordering::AcqRel);
                Err(ClusterError::ProtocolViolation(
                    "unexpected TunnelRequest received on master response stream".to_string(),
                ))
            }
            Err(err) => {
                let is_transport = matches!(
                    err,
                    ClusterError::ConnectionClosed
                        | ClusterError::UnexpectedEof
                        | ClusterError::Io(_)
                        | ClusterError::Timeout { .. }
                );
                if is_transport {
                    let consec = lease.record_transport_failure();
                    self.maybe_evict_half_open(&lease, consec);
                } else {
                    lease.record_failure();
                }
                self.inner
                    .metrics
                    .total_failed
                    .fetch_add(1, Ordering::AcqRel);
                Err(err)
            }
        }
    }

    fn maybe_evict_half_open(&self, lease: &crate::directory::DispatchLease, consec: u32) {
        if let Some(teardown) = self.inner.directory.evict_unhealthy_data_channel(
            lease.node_id(),
            lease.session_id(),
            lease.session_epoch(),
            consec,
        ) {
            spawn_teardowns(
                &self.inner,
                vec![teardown],
                self.inner.transport.data.close_grace,
            );
        }
    }
}

async fn send_cancel_and_close(
    write_half: &mut WriteHalf<ClusterStream>,
    request_id: u64,
    reason: TunnelCancelReason,
    limits: &ClusterProtocolLimits,
) -> ClusterResult<()> {
    let cancel = DataFrame::TunnelCancel { request_id, reason };
    if let Ok(encoded) =
        encode_data_checked_with_policy(&cancel, limits, &TunnelHeaderPolicies::default())
    {
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            write_encoded_frame(write_half, &encoded),
        )
        .await;
    }
    let _ = write_half.shutdown().await;
    Ok(())
}
