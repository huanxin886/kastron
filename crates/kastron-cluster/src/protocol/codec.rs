use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{
    ClusterProtocolLimits, HARD_MAX_CONTROL_FRAME_BYTES, HARD_MAX_FRAME_BYTES, HARD_MAX_STREAMS,
    MAX_CALLER_FIELD_BYTES, MAX_CALLER_SCOPES, MAX_DRAIN_REASON_BYTES, MAX_REQUEST_PATH_BYTES,
    MAX_REQUEST_QUERY_BYTES, MAX_ROUTE_BINDINGS, validate_identifier,
};
use crate::error::{ClusterError, ClusterResult};
use crate::protocol::frames::{
    CLUSTER_MAGIC, CLUSTER_PROTOCOL_VERSION, ControlFrame, DataFrame, FRAME_HEADER_LEN, FrameType,
    RouteBinding, TunnelCaller, TunnelCancelReason,
};
use crate::protocol::headers::{
    RequestHeaderPolicy, ResponseHeaderPolicy, TunnelHeaderPolicies, is_http_token_byte,
    sanitize_request_headers, sanitize_response_headers, validate_headers_budget,
};

/// 已解码的固定 20 字节二进制帧头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u16,
    pub frame_type: FrameType,
    pub flags: u8,
    pub stream_or_req_id: u64,
    pub payload_len: u32,
}

#[derive(Serialize, Deserialize)]
struct TunnelRequestMeta {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    caller: Option<TunnelCaller>,
    deadline_ms: u64,
    idempotent: bool,
}

#[derive(Serialize, Deserialize)]
struct TunnelResponseMeta {
    status: u16,
    headers: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize)]
struct TunnelCancelPayload {
    request_id: u64,
    reason: TunnelCancelReason,
}

/// 在为帧负载分配任何内存之前校验 20 字节固定帧头，并按帧类型执行独立上限。
///
/// - 控制帧 (`1..=7`) 上限严格封顶在 `min(max_frame_bytes, HARD_MAX_CONTROL_FRAME_BYTES)`（≤ 64 KiB）；
/// - 业务帧 (`16..=18`) 上限封顶在 `min(max_frame_bytes, HARD_MAX_FRAME_BYTES)`；
/// - 上游 `TunnelResponse` 超限时返回 [`ClusterError::UpstreamResponseTooLarge`]（对外映射 `502` 而非客户端 `413`）。
pub fn decode_frame_header(
    raw: &[u8; FRAME_HEADER_LEN],
    max_frame_bytes: usize,
) -> ClusterResult<FrameHeader> {
    if raw[0..4] != CLUSTER_MAGIC {
        return Err(ClusterError::InvalidMagic);
    }
    let version = u16::from_be_bytes([raw[4], raw[5]]);
    if version != CLUSTER_PROTOCOL_VERSION {
        return Err(ClusterError::UnsupportedVersion {
            found: version,
            expected: CLUSTER_PROTOCOL_VERSION,
        });
    }
    let frame_type = FrameType::from_byte(raw[6])?;
    let flags = raw[7];
    if flags != 0 {
        return Err(ClusterError::ProtocolViolation(format!(
            "unsupported non-zero cluster frame flags: {flags:#x}"
        )));
    }
    let stream_or_req_id = u64::from_be_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let payload_len = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);

    let effective_max = if frame_type.is_control() {
        max_frame_bytes.min(HARD_MAX_CONTROL_FRAME_BYTES)
    } else {
        max_frame_bytes.min(HARD_MAX_FRAME_BYTES)
    };
    if (payload_len as usize) > effective_max {
        if frame_type == FrameType::TunnelResponse {
            return Err(ClusterError::UpstreamResponseTooLarge {
                kind: "frame",
                size: payload_len as usize,
                max: effective_max,
            });
        }
        return Err(ClusterError::FrameTooLarge {
            size: payload_len as usize,
            max: effective_max,
        });
    }
    Ok(FrameHeader {
        version,
        frame_type,
        flags,
        stream_or_req_id,
        payload_len,
    })
}

pub(crate) fn encode_frame_header(
    frame_type: FrameType,
    stream_or_req_id: u64,
    payload_len: u32,
) -> [u8; FRAME_HEADER_LEN] {
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&CLUSTER_MAGIC);
    header[4..6].copy_from_slice(&CLUSTER_PROTOCOL_VERSION.to_be_bytes());
    header[6] = frame_type as u8;
    header[7] = 0;
    header[8..16].copy_from_slice(&stream_or_req_id.to_be_bytes());
    header[16..20].copy_from_slice(&payload_len.to_be_bytes());
    header
}

/// 校验控制帧并预编码为完整二进制帧字节块（含 20 字节大端帧头，总负载封顶 ≤ 64 KiB）。
pub fn encode_control_checked(
    frame: &ControlFrame,
    limits: &ClusterProtocolLimits,
) -> ClusterResult<Bytes> {
    let limits = limits.clamped();
    validate_control_frame(frame)?;
    let payload = serialize_json(frame)?;
    let max_ctrl = limits.max_frame_bytes.min(HARD_MAX_CONTROL_FRAME_BYTES);
    pack_full_frame(
        frame.frame_type(),
        frame.stream_or_req_id(),
        &payload,
        &[],
        max_ctrl,
        false,
    )
}

/// 使用默认严格方向策略校验并预编码业务隧道帧。
///
/// - `TunnelRequest` 默认强剥离敏感请求头、`x-kastron-*` 与静/动态逐跳头；
/// - `TunnelResponse` 强剥离 `content-length`、`transfer-encoding`、`trailer`、`x-kastron-*` 与静/动态逐跳头
///   （保留 `set-cookie` 交由网关按 `allow_response_set_cookie` 策略裁决，避免误杀已授权路由的响应 Cookie）。
pub fn encode_data_checked(
    frame: &DataFrame,
    limits: &ClusterProtocolLimits,
) -> ClusterResult<Bytes> {
    let policies = TunnelHeaderPolicies {
        request: RequestHeaderPolicy::strict(),
        response: ResponseHeaderPolicy::strict().with_allow_set_cookie(true),
    };
    encode_data_checked_with_policy(frame, limits, &policies)
}

/// 使用显式双方向头策略校验并预编码业务隧道帧。
pub fn encode_data_checked_with_policy(
    frame: &DataFrame,
    limits: &ClusterProtocolLimits,
    policies: &TunnelHeaderPolicies,
) -> ClusterResult<Bytes> {
    let limits = limits.clamped();
    match frame {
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
        } => {
            validate_request_fields(
                *request_id,
                method,
                path,
                query.as_deref(),
                headers,
                body,
                caller.as_ref(),
                &limits,
            )?;
            let sanitized_headers = sanitize_request_headers(headers, &policies.request);
            let meta = TunnelRequestMeta {
                method: method.clone(),
                path: path.clone(),
                query: query.clone(),
                headers: sanitized_headers,
                caller: caller.clone(),
                deadline_ms: *deadline_ms,
                idempotent: *idempotent,
            };
            let meta_bytes = serialize_json(&meta)?;
            let head = pack_len_prefixed_meta(&meta_bytes)?;
            pack_full_frame(
                FrameType::TunnelRequest,
                *request_id,
                &head,
                body,
                limits.max_frame_bytes,
                false,
            )
        }
        DataFrame::TunnelResponse {
            request_id,
            status,
            headers,
            body,
        } => {
            validate_response_fields(*request_id, *status, headers, body, &limits)?;
            let sanitized_headers = sanitize_response_headers(headers, &policies.response);
            let meta = TunnelResponseMeta {
                status: *status,
                headers: sanitized_headers,
            };
            let meta_bytes = serialize_json(&meta)?;
            let head = pack_len_prefixed_meta(&meta_bytes)?;
            pack_full_frame(
                FrameType::TunnelResponse,
                *request_id,
                &head,
                body,
                limits.max_frame_bytes,
                true,
            )
        }
        DataFrame::TunnelCancel { request_id, reason } => {
            if *request_id == 0 {
                return Err(ClusterError::ProtocolViolation(
                    "tunnel cancel request_id must be non-zero".to_string(),
                ));
            }
            let payload = serialize_json(&TunnelCancelPayload {
                request_id: *request_id,
                reason: *reason,
            })?;
            pack_full_frame(
                FrameType::TunnelCancel,
                *request_id,
                &payload,
                &[],
                limits.max_frame_bytes,
                false,
            )
        }
    }
}

/// 将经预编码的完整帧写入异步流并 `flush`。
pub async fn write_encoded_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    encoded: &[u8],
) -> ClusterResult<()> {
    writer.write_all(encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// 从控制通道异步读取并严格校验单帧 [`ControlFrame`]。
///
/// 若收到业务帧类型字节立即报错拒绝，防止控制面与业务面帧混淆。
pub async fn read_control_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &ClusterProtocolLimits,
) -> ClusterResult<ControlFrame> {
    let limits = limits.clamped();
    let (header, payload) = read_raw_frame(reader, limits.max_frame_bytes).await?;
    if !header.frame_type.is_control() {
        return Err(ClusterError::ProtocolViolation(format!(
            "received non-control frame {:?} on control channel",
            header.frame_type
        )));
    }
    let frame: ControlFrame = deserialize_json(&payload)?;
    if frame.frame_type() != header.frame_type {
        return Err(ClusterError::ProtocolViolation(
            "control frame payload variant mismatches header frame_type".to_string(),
        ));
    }
    if frame.stream_or_req_id() != header.stream_or_req_id {
        return Err(ClusterError::ProtocolViolation(
            "control frame stream_or_req_id mismatches header".to_string(),
        ));
    }
    validate_control_frame(&frame)?;
    Ok(frame)
}

/// 使用默认方向策略从业务隧道流异步读取并严格校验单帧 [`DataFrame`]。
pub async fn read_data_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &ClusterProtocolLimits,
) -> ClusterResult<DataFrame> {
    let policies = TunnelHeaderPolicies {
        request: RequestHeaderPolicy::strict(),
        response: ResponseHeaderPolicy::strict().with_allow_set_cookie(true),
    };
    read_data_frame_with_policy(reader, limits, &policies).await
}

/// 使用显式双方向头策略从业务隧道流读取并校验单帧 [`DataFrame`]。
pub async fn read_data_frame_with_policy<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &ClusterProtocolLimits,
    policies: &TunnelHeaderPolicies,
) -> ClusterResult<DataFrame> {
    let limits = limits.clamped();
    let (header, payload) = read_raw_frame(reader, limits.max_frame_bytes).await?;
    if !header.frame_type.is_data() {
        return Err(ClusterError::ProtocolViolation(format!(
            "received non-data frame {:?} on data channel",
            header.frame_type
        )));
    }
    match header.frame_type {
        FrameType::TunnelRequest => {
            let (meta_bytes, body) = split_len_prefixed_meta(payload)?;
            let meta: TunnelRequestMeta = deserialize_json(&meta_bytes)?;
            validate_request_fields(
                header.stream_or_req_id,
                &meta.method,
                &meta.path,
                meta.query.as_deref(),
                &meta.headers,
                &body,
                meta.caller.as_ref(),
                &limits,
            )?;
            let headers = sanitize_request_headers(&meta.headers, &policies.request);
            Ok(DataFrame::TunnelRequest {
                request_id: header.stream_or_req_id,
                method: meta.method,
                path: meta.path,
                query: meta.query,
                headers,
                body,
                caller: meta.caller,
                deadline_ms: meta.deadline_ms,
                idempotent: meta.idempotent,
            })
        }
        FrameType::TunnelResponse => {
            let (meta_bytes, body) = split_len_prefixed_meta(payload)?;
            let meta: TunnelResponseMeta = deserialize_json(&meta_bytes)?;
            validate_response_fields(
                header.stream_or_req_id,
                meta.status,
                &meta.headers,
                &body,
                &limits,
            )?;
            let headers = sanitize_response_headers(&meta.headers, &policies.response);
            Ok(DataFrame::TunnelResponse {
                request_id: header.stream_or_req_id,
                status: meta.status,
                headers,
                body,
            })
        }
        FrameType::TunnelCancel => {
            let cancel: TunnelCancelPayload = deserialize_json(&payload)?;
            if cancel.request_id == 0 || cancel.request_id != header.stream_or_req_id {
                return Err(ClusterError::ProtocolViolation(
                    "tunnel cancel request_id is zero or mismatches header".to_string(),
                ));
            }
            Ok(DataFrame::TunnelCancel {
                request_id: cancel.request_id,
                reason: cancel.reason,
            })
        }
        _ => Err(ClusterError::ProtocolViolation(
            "unexpected frame type in data decoder".to_string(),
        )),
    }
}

async fn read_raw_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> ClusterResult<(FrameHeader, Bytes)> {
    let mut header_buf = [0u8; FRAME_HEADER_LEN];
    let first = reader.read(&mut header_buf[..1]).await?;
    if first == 0 {
        return Err(ClusterError::ConnectionClosed);
    }
    reader.read_exact(&mut header_buf[1..]).await?;
    let header = decode_frame_header(&header_buf, max_frame_bytes)?;
    let payload_len = header.payload_len as usize;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok((header, Bytes::from(payload)))
}

fn pack_full_frame(
    frame_type: FrameType,
    stream_or_req_id: u64,
    head: &[u8],
    tail: &[u8],
    max_payload: usize,
    is_upstream_response: bool,
) -> ClusterResult<Bytes> {
    let total_payload = head.len().saturating_add(tail.len());
    if total_payload > max_payload {
        if is_upstream_response {
            return Err(ClusterError::UpstreamResponseTooLarge {
                kind: "frame",
                size: total_payload,
                max: max_payload,
            });
        }
        return Err(ClusterError::FrameTooLarge {
            size: total_payload,
            max: max_payload,
        });
    }
    let payload_len = u32::try_from(total_payload).map_err(|_| {
        if is_upstream_response {
            ClusterError::UpstreamResponseTooLarge {
                kind: "frame",
                size: total_payload,
                max: max_payload,
            }
        } else {
            ClusterError::FrameTooLarge {
                size: total_payload,
                max: max_payload,
            }
        }
    })?;
    let header_bytes = encode_frame_header(frame_type, stream_or_req_id, payload_len);
    let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + total_payload);
    out.put_slice(&header_bytes);
    if !head.is_empty() {
        out.put_slice(head);
    }
    if !tail.is_empty() {
        out.put_slice(tail);
    }
    Ok(out.freeze())
}

fn pack_len_prefixed_meta(meta_bytes: &[u8]) -> ClusterResult<Bytes> {
    let meta_len = u32::try_from(meta_bytes.len())
        .map_err(|_| ClusterError::ProtocolViolation("metadata exceeds u32 length".to_string()))?;
    let mut buf = BytesMut::with_capacity(4 + meta_bytes.len());
    buf.put_u32(meta_len);
    buf.put_slice(meta_bytes);
    Ok(buf.freeze())
}

fn split_len_prefixed_meta(payload: Bytes) -> ClusterResult<(Bytes, Bytes)> {
    if payload.len() < 4 {
        return Err(ClusterError::ProtocolViolation(
            "data frame payload shorter than metadata length prefix".to_string(),
        ));
    }
    let meta_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let body_start = 4usize
        .checked_add(meta_len)
        .ok_or_else(|| ClusterError::ProtocolViolation("metadata length overflow".to_string()))?;
    if body_start > payload.len() {
        return Err(ClusterError::ProtocolViolation(
            "metadata length exceeds data frame payload size".to_string(),
        ));
    }
    Ok((payload.slice(4..body_start), payload.slice(body_start..)))
}

fn serialize_json<T: Serialize>(value: &T) -> ClusterResult<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|e| ClusterError::ProtocolViolation(format!("json encode failed: {e}")))
}

fn deserialize_json<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> ClusterResult<T> {
    serde_json::from_slice(bytes)
        .map_err(|e| ClusterError::ProtocolViolation(format!("json decode failed: {e}")))
}

fn validate_control_frame(frame: &ControlFrame) -> ClusterResult<()> {
    validate_identifier(frame.session_id(), "session_id")
        .map_err(|e| ClusterError::ProtocolViolation(e.to_string()))?;

    match frame {
        ControlFrame::SessionBind {
            declared_node_id,
            routes,
            max_data_streams,
            max_frame_bytes,
            ..
        } => {
            validate_identifier(declared_node_id, "declared_node_id")
                .map_err(|e| ClusterError::ProtocolViolation(e.to_string()))?;
            if *max_data_streams == 0 || (*max_data_streams as usize) > HARD_MAX_STREAMS {
                return Err(ClusterError::ProtocolViolation(format!(
                    "session_bind max_data_streams must be within 1..={HARD_MAX_STREAMS}"
                )));
            }
            if *max_frame_bytes < 1024 || (*max_frame_bytes as usize) > HARD_MAX_FRAME_BYTES {
                return Err(ClusterError::ProtocolViolation(format!(
                    "session_bind max_frame_bytes must be within 1024..={HARD_MAX_FRAME_BYTES}"
                )));
            }
            if routes.len() > MAX_ROUTE_BINDINGS {
                return Err(ClusterError::ProtocolViolation(format!(
                    "session_bind exceeds max {MAX_ROUTE_BINDINGS} route bindings"
                )));
            }
            for route in routes {
                validate_route_binding(route)?;
            }
        }
        ControlFrame::SessionActivate {
            heartbeat_interval_ms,
            lease_ttl_ms,
            ..
        } => {
            if *heartbeat_interval_ms == 0 || *lease_ttl_ms <= *heartbeat_interval_ms {
                return Err(ClusterError::ProtocolViolation(
                    "session_activate requires heartbeat_interval_ms > 0 and lease_ttl_ms > heartbeat_interval_ms"
                        .to_string(),
                ));
            }
        }
        ControlFrame::Heartbeat { cpu_milli, .. } => {
            if let Some(cpu) = cpu_milli {
                if *cpu > 1_000_000 {
                    return Err(ClusterError::ProtocolViolation(
                        "heartbeat cpu_milli exceeds sane upper bound".to_string(),
                    ));
                }
            }
        }
        ControlFrame::DrainNode { reason, .. } => {
            if reason.len() > MAX_DRAIN_REASON_BYTES || contains_control_chars(reason) {
                return Err(ClusterError::ProtocolViolation(format!(
                    "drain_node reason exceeds {MAX_DRAIN_REASON_BYTES}B or contains control chars"
                )));
            }
        }
        ControlFrame::HeartbeatAck { .. }
        | ControlFrame::ResumeNode { .. }
        | ControlFrame::SessionClose { .. } => {}
    }
    Ok(())
}

fn validate_route_binding(route: &RouteBinding) -> ClusterResult<()> {
    if route.prefix.is_empty()
        || !route.prefix.starts_with('/')
        || route.prefix.len() > 256
        || contains_control_chars(&route.prefix)
    {
        return Err(ClusterError::ProtocolViolation(
            "route binding prefix must start with `/` without control characters".to_string(),
        ));
    }
    if route.methods.is_empty() || route.methods.len() > 16 {
        return Err(ClusterError::ProtocolViolation(
            "route binding methods must contain 1..=16 valid HTTP methods".to_string(),
        ));
    }
    for method in &route.methods {
        if method.is_empty() || method.len() > 32 || !method.bytes().all(is_http_token_byte) {
            return Err(ClusterError::ProtocolViolation(
                "route binding contains invalid HTTP method".to_string(),
            ));
        }
    }
    if route.weight == 0 || route.max_inflight == 0 {
        return Err(ClusterError::ProtocolViolation(
            "route binding weight and max_inflight must be non-zero".to_string(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_request_fields(
    request_id: u64,
    method: &str,
    path: &str,
    query: Option<&str>,
    headers: &[(String, String)],
    body: &Bytes,
    caller: Option<&TunnelCaller>,
    limits: &ClusterProtocolLimits,
) -> ClusterResult<()> {
    if request_id == 0 {
        return Err(ClusterError::ProtocolViolation(
            "tunnel request_id must be non-zero".to_string(),
        ));
    }
    if method.is_empty() || method.len() > 32 || !method.bytes().all(is_http_token_byte) {
        return Err(ClusterError::ProtocolViolation(
            "tunnel request contains invalid http method".to_string(),
        ));
    }
    if path.is_empty()
        || !path.starts_with('/')
        || path.len() > MAX_REQUEST_PATH_BYTES
        || contains_control_chars(path)
    {
        return Err(ClusterError::ProtocolViolation(format!(
            "tunnel request path is invalid or exceeds {MAX_REQUEST_PATH_BYTES}B"
        )));
    }
    if let Some(q) = query {
        if q.len() > MAX_REQUEST_QUERY_BYTES || contains_control_chars(q) {
            return Err(ClusterError::ProtocolViolation(format!(
                "tunnel request query exceeds {MAX_REQUEST_QUERY_BYTES}B or contains control characters"
            )));
        }
    }
    if let Some(c) = caller {
        validate_caller(c)?;
    }
    validate_headers_budget(headers, limits)?;
    if body.len() > limits.max_body_bytes {
        return Err(ClusterError::BodyTooLarge {
            size: body.len(),
            max: limits.max_body_bytes,
        });
    }
    Ok(())
}

fn validate_caller(caller: &TunnelCaller) -> ClusterResult<()> {
    if caller.subject.is_empty()
        || caller.subject.len() > MAX_CALLER_FIELD_BYTES
        || contains_control_chars(&caller.subject)
    {
        return Err(ClusterError::ProtocolViolation(
            "tunnel caller subject is invalid or too long".to_string(),
        ));
    }
    if caller.scheme.is_empty()
        || caller.scheme.len() > 64
        || contains_control_chars(&caller.scheme)
    {
        return Err(ClusterError::ProtocolViolation(
            "tunnel caller scheme is invalid or too long".to_string(),
        ));
    }
    if caller.scopes.len() > MAX_CALLER_SCOPES {
        return Err(ClusterError::ProtocolViolation(format!(
            "tunnel caller scopes count exceeds max {MAX_CALLER_SCOPES}"
        )));
    }
    for scope in &caller.scopes {
        if scope.is_empty() || scope.len() > MAX_CALLER_FIELD_BYTES || contains_control_chars(scope)
        {
            return Err(ClusterError::ProtocolViolation(
                "tunnel caller scope entry is invalid or too long".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_response_fields(
    request_id: u64,
    status: u16,
    headers: &[(String, String)],
    body: &Bytes,
    limits: &ClusterProtocolLimits,
) -> ClusterResult<()> {
    if request_id == 0 {
        return Err(ClusterError::ProtocolViolation(
            "tunnel response request_id must be non-zero".to_string(),
        ));
    }
    // 禁止 1xx 临时状态码穿透至 Master HTTP 网关，防协议升级走私与状态机破坏。
    if !(200..=599).contains(&status) {
        return Err(ClusterError::ProtocolViolation(format!(
            "invalid or 1xx http status code in tunnel response: {status}"
        )));
    }
    validate_headers_budget(headers, limits).map_err(|err| match err {
        ClusterError::TooManyHeaders { count, max } => ClusterError::UpstreamResponseTooLarge {
            kind: "headers_count",
            size: count,
            max,
        },
        ClusterError::HeadersTooLarge { size, max } => ClusterError::UpstreamResponseTooLarge {
            kind: "headers_bytes",
            size,
            max,
        },
        other => other,
    })?;
    if body.len() > limits.max_body_bytes {
        return Err(ClusterError::UpstreamResponseTooLarge {
            kind: "body",
            size: body.len(),
            max: limits.max_body_bytes,
        });
    }
    Ok(())
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}
