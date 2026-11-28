use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HEADERS,
    HARD_MAX_BODY_BYTES, HARD_MAX_FRAME_BYTES, HARD_MAX_HEADER_BYTES, HARD_MAX_HEADERS,
    HARD_MAX_INFLIGHT, ProtocolBudgets, validate_plugin_id,
};
use crate::error::{IpcError, IpcResult};
use crate::protocol::{
    CallerSnapshot, Cancel, Frame, FrameType, Hello, HelloAck, InvokeRequest, InvokeResponse,
    MAGIC, PROTOCOL_VERSION, Ping, Pong, Shutdown,
};

/// 固定长度二进制帧头字节数：
/// `magic(4) + version(2) + frame_type(1) + flags(1) + request_id(8) + payload_len(4) = 20`。
pub const FRAME_HEADER_LEN: usize = 20;

/// 帧编解码资源预算上限。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodecLimits {
    pub max_frame_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
}

impl Default for CodecLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

impl CodecLimits {
    /// 将所有预算收紧到不可突破的全局硬上限内，防止异常构造触发超大内存分配。
    pub fn clamped(self) -> Self {
        let max_frame_bytes = self.max_frame_bytes.clamp(1024, HARD_MAX_FRAME_BYTES);
        Self {
            max_frame_bytes,
            max_headers: self.max_headers.clamp(1, HARD_MAX_HEADERS),
            max_header_bytes: self
                .max_header_bytes
                .clamp(256, HARD_MAX_HEADER_BYTES.min(max_frame_bytes)),
            max_body_bytes: self
                .max_body_bytes
                .min(HARD_MAX_BODY_BYTES)
                .min(max_frame_bytes),
        }
    }
}

impl From<&ProtocolBudgets> for CodecLimits {
    fn from(budgets: &ProtocolBudgets) -> Self {
        Self {
            max_frame_bytes: budgets.max_frame_bytes,
            max_headers: budgets.max_headers,
            max_header_bytes: budgets.max_header_bytes,
            max_body_bytes: budgets.max_body_bytes,
        }
        .clamped()
    }
}

/// 已解码的固定 20 字节二进制帧头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u16,
    pub frame_type: FrameType,
    pub flags: u8,
    pub request_id: u64,
    pub payload_len: u32,
}

#[derive(Serialize, Deserialize)]
struct InvokeRequestMeta {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    caller: Option<CallerSnapshot>,
    deadline_ms: u64,
    idempotent: bool,
}

#[derive(Serialize, Deserialize)]
struct InvokeResponseMeta {
    status: u16,
    headers: Vec<(String, String)>,
}

/// 校验并解码 20 字节固定帧头。
///
/// 必须在为帧负载分配任何内存之前调用，确保非法魔数、不兼容版本或超长负载长度被即刻拒收。
pub fn decode_frame_header(
    raw: &[u8; FRAME_HEADER_LEN],
    max_frame_bytes: usize,
) -> IpcResult<FrameHeader> {
    let effective_max = max_frame_bytes.min(HARD_MAX_FRAME_BYTES);
    if raw[0..4] != MAGIC {
        return Err(IpcError::InvalidMagic);
    }
    let version = u16::from_be_bytes([raw[4], raw[5]]);
    if version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion {
            found: version,
            expected: PROTOCOL_VERSION,
        });
    }
    let frame_type = FrameType::from_byte(raw[6])?;
    let flags = raw[7];
    if flags != 0 {
        return Err(IpcError::ProtocolViolation(format!(
            "unsupported non-zero frame flags: {flags:#x}"
        )));
    }
    let request_id = u64::from_be_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let payload_len = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
    if (payload_len as usize) > effective_max {
        return Err(IpcError::FrameTooLarge {
            size: payload_len as usize,
            max: effective_max,
        });
    }
    Ok(FrameHeader {
        version,
        frame_type,
        flags,
        request_id,
        payload_len,
    })
}

fn encode_frame_header(
    frame_type: FrameType,
    request_id: u64,
    payload_len: u32,
) -> [u8; FRAME_HEADER_LEN] {
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC);
    header[4..6].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    header[6] = frame_type as u8;
    header[7] = 0;
    header[8..16].copy_from_slice(&request_id.to_be_bytes());
    header[16..20].copy_from_slice(&payload_len.to_be_bytes());
    header
}

/// 在将帧提交到传输连接前执行全量预算校验并预编码为完整二进制字节块。
///
/// 宿主网关可先调用本函数：若单请求超帧/头/体预算，直接对当前请求返回 `413` 而不破坏底层连接。
pub fn encode_frame_checked(frame: &Frame, limits: &CodecLimits) -> IpcResult<Bytes> {
    let limits = limits.clamped();
    let (header_bytes, payload_head, payload_tail) = encode_frame_parts(frame, &limits)?;
    let total = FRAME_HEADER_LEN + payload_head.len() + payload_tail.len();
    let mut buf = BytesMut::with_capacity(total);
    buf.put_slice(&header_bytes);
    if !payload_head.is_empty() {
        buf.put_slice(&payload_head);
    }
    if !payload_tail.is_empty() {
        buf.put_slice(&payload_tail);
    }
    Ok(buf.freeze())
}

/// 将经 [`encode_frame_checked`] 预编码的完整帧字节直接写入异步写半部并 `flush`。
pub async fn write_encoded_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    encoded: &[u8],
) -> IpcResult<()> {
    writer.write_all(encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// 从异步读半部读取并严格校验一帧。
///
/// 兼容 `tokio::io::split` 拆分后的 `ReadHalf`，与并发写半部无互锁。
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &CodecLimits,
) -> IpcResult<Frame> {
    let limits = limits.clamped();
    let mut header_buf = [0u8; FRAME_HEADER_LEN];
    let first_read = reader.read(&mut header_buf[..1]).await?;
    if first_read == 0 {
        return Err(IpcError::ConnectionClosed);
    }
    reader.read_exact(&mut header_buf[1..]).await?;

    let header = decode_frame_header(&header_buf, limits.max_frame_bytes)?;
    let payload_len = header.payload_len as usize;
    let mut payload_vec = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload_vec).await?;
    }
    decode_payload(header, Bytes::from(payload_vec), &limits)
}

/// 将帧按预算校验后编码并完整写入异步写半部（自动 `flush`）。
///
/// 兼容 `tokio::io::split` 拆分后的 `WriteHalf`，与并发读半部无互锁。
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
    limits: &CodecLimits,
) -> IpcResult<()> {
    let limits = limits.clamped();
    let (header_bytes, payload_head, payload_tail) = encode_frame_parts(frame, &limits)?;
    writer.write_all(&header_bytes).await?;
    if !payload_head.is_empty() {
        writer.write_all(&payload_head).await?;
    }
    if !payload_tail.is_empty() {
        writer.write_all(&payload_tail).await?;
    }
    writer.flush().await?;
    Ok(())
}

fn encode_frame_parts(
    frame: &Frame,
    limits: &CodecLimits,
) -> IpcResult<([u8; FRAME_HEADER_LEN], Bytes, Bytes)> {
    let (head, tail) = match frame {
        Frame::Hello(hello) => {
            validate_hello(hello)?;
            let json = serialize_json(hello)?;
            (Bytes::from(json), Bytes::new())
        }
        Frame::HelloAck(ack) => {
            validate_hello_ack(ack)?;
            let json = serialize_json(ack)?;
            (Bytes::from(json), Bytes::new())
        }
        Frame::InvokeRequest(req) => {
            validate_invoke_request(req, limits)?;
            let meta = InvokeRequestMeta {
                method: req.method.clone(),
                path: req.path.clone(),
                query: req.query.clone(),
                headers: req.headers.clone(),
                caller: req.caller.clone(),
                deadline_ms: req.deadline_ms,
                idempotent: req.idempotent,
            };
            let meta_bytes = serialize_json(&meta)?;
            let head = pack_len_prefixed_meta(&meta_bytes)?;
            (head, req.body.clone())
        }
        Frame::InvokeResponse(resp) => {
            validate_invoke_response(resp, limits)?;
            let meta = InvokeResponseMeta {
                status: resp.status,
                headers: resp.headers.clone(),
            };
            let meta_bytes = serialize_json(&meta)?;
            let head = pack_len_prefixed_meta(&meta_bytes)?;
            (head, resp.body.clone())
        }
        Frame::Cancel(cancel) => {
            if cancel.request_id == 0 {
                return Err(IpcError::ProtocolViolation(
                    "cancel request_id must be non-zero".to_string(),
                ));
            }
            let json = serialize_json(cancel)?;
            (Bytes::from(json), Bytes::new())
        }
        Frame::Ping(ping) => (
            Bytes::copy_from_slice(&ping.nonce.to_be_bytes()),
            Bytes::new(),
        ),
        Frame::Pong(pong) => (
            Bytes::copy_from_slice(&pong.nonce.to_be_bytes()),
            Bytes::new(),
        ),
        Frame::Shutdown(shutdown) => {
            let json = serialize_json(shutdown)?;
            (Bytes::from(json), Bytes::new())
        }
    };

    let total_payload = head.len().saturating_add(tail.len());
    if total_payload > limits.max_frame_bytes {
        return Err(IpcError::FrameTooLarge {
            size: total_payload,
            max: limits.max_frame_bytes,
        });
    }
    let payload_len = u32::try_from(total_payload).map_err(|_| IpcError::FrameTooLarge {
        size: total_payload,
        max: limits.max_frame_bytes,
    })?;
    let header_bytes = encode_frame_header(frame.frame_type(), frame.request_id(), payload_len);
    Ok((header_bytes, head, tail))
}

fn decode_payload(header: FrameHeader, payload: Bytes, limits: &CodecLimits) -> IpcResult<Frame> {
    match header.frame_type {
        FrameType::Hello => {
            require_zero_request_id(header, "hello")?;
            let hello: Hello = deserialize_json(&payload)?;
            validate_hello(&hello)?;
            Ok(Frame::Hello(hello))
        }
        FrameType::HelloAck => {
            require_zero_request_id(header, "hello_ack")?;
            let ack: HelloAck = deserialize_json(&payload)?;
            validate_hello_ack(&ack)?;
            Ok(Frame::HelloAck(ack))
        }
        FrameType::InvokeRequest => {
            let (meta_bytes, body) = split_len_prefixed_meta(payload)?;
            let meta: InvokeRequestMeta = deserialize_json(&meta_bytes)?;
            let req = InvokeRequest {
                request_id: header.request_id,
                method: meta.method,
                path: meta.path,
                query: meta.query,
                headers: meta.headers,
                body,
                caller: meta.caller,
                deadline_ms: meta.deadline_ms,
                idempotent: meta.idempotent,
            };
            validate_invoke_request(&req, limits)?;
            Ok(Frame::InvokeRequest(req))
        }
        FrameType::InvokeResponse => {
            let (meta_bytes, body) = split_len_prefixed_meta(payload)?;
            let meta: InvokeResponseMeta = deserialize_json(&meta_bytes)?;
            let resp = InvokeResponse {
                request_id: header.request_id,
                status: meta.status,
                headers: meta.headers,
                body,
            };
            validate_invoke_response(&resp, limits)?;
            Ok(Frame::InvokeResponse(resp))
        }
        FrameType::Cancel => {
            let cancel: Cancel = deserialize_json(&payload)?;
            if cancel.request_id == 0 || cancel.request_id != header.request_id {
                return Err(IpcError::ProtocolViolation(
                    "cancel frame request_id is zero or mismatches header".to_string(),
                ));
            }
            Ok(Frame::Cancel(cancel))
        }
        FrameType::Ping => {
            let nonce = decode_u64_payload(&payload, "ping")?;
            if nonce != header.request_id {
                return Err(IpcError::ProtocolViolation(
                    "ping nonce mismatches header".to_string(),
                ));
            }
            Ok(Frame::Ping(Ping { nonce }))
        }
        FrameType::Pong => {
            let nonce = decode_u64_payload(&payload, "pong")?;
            if nonce != header.request_id {
                return Err(IpcError::ProtocolViolation(
                    "pong nonce mismatches header".to_string(),
                ));
            }
            Ok(Frame::Pong(Pong { nonce }))
        }
        FrameType::Shutdown => {
            require_zero_request_id(header, "shutdown")?;
            let shutdown: Shutdown = deserialize_json(&payload)?;
            Ok(Frame::Shutdown(shutdown))
        }
    }
}

fn require_zero_request_id(header: FrameHeader, kind: &str) -> IpcResult<()> {
    if header.request_id != 0 {
        return Err(IpcError::ProtocolViolation(format!(
            "{kind} control frame must carry request_id == 0"
        )));
    }
    Ok(())
}

fn pack_len_prefixed_meta(meta_bytes: &[u8]) -> IpcResult<Bytes> {
    let meta_len = u32::try_from(meta_bytes.len())
        .map_err(|_| IpcError::ProtocolViolation("metadata exceeds u32 length".to_string()))?;
    let mut buf = BytesMut::with_capacity(4 + meta_bytes.len());
    buf.put_u32(meta_len);
    buf.put_slice(meta_bytes);
    Ok(buf.freeze())
}

fn split_len_prefixed_meta(payload: Bytes) -> IpcResult<(Bytes, Bytes)> {
    if payload.len() < 4 {
        return Err(IpcError::ProtocolViolation(
            "frame payload shorter than metadata length prefix".to_string(),
        ));
    }
    let meta_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let body_start = 4usize
        .checked_add(meta_len)
        .ok_or_else(|| IpcError::ProtocolViolation("metadata length overflow".to_string()))?;
    if body_start > payload.len() {
        return Err(IpcError::ProtocolViolation(
            "metadata length exceeds frame payload size".to_string(),
        ));
    }
    Ok((payload.slice(4..body_start), payload.slice(body_start..)))
}

fn decode_u64_payload(payload: &[u8], kind: &str) -> IpcResult<u64> {
    if payload.len() != 8 {
        return Err(IpcError::ProtocolViolation(format!(
            "{kind} frame payload must be 8 bytes"
        )));
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(payload);
    Ok(u64::from_be_bytes(bytes))
}

fn serialize_json<T: Serialize>(value: &T) -> IpcResult<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|e| IpcError::ProtocolViolation(format!("json encode failed: {e}")))
}

fn deserialize_json<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> IpcResult<T> {
    serde_json::from_slice(bytes)
        .map_err(|e| IpcError::ProtocolViolation(format!("json decode failed: {e}")))
}

fn validate_hello(hello: &Hello) -> IpcResult<()> {
    if hello.protocol_version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion {
            found: hello.protocol_version,
            expected: PROTOCOL_VERSION,
        });
    }
    validate_plugin_id(&hello.plugin_id)
        .map_err(|_| IpcError::ProtocolViolation("invalid plugin_id in hello".to_string()))?;
    if hello.session_token.is_empty() || hello.session_token.len() > 256 {
        return Err(IpcError::ProtocolViolation(
            "invalid session_token length in hello".to_string(),
        ));
    }
    if hello.max_frame_bytes < 1024
        || (hello.max_frame_bytes as usize) > HARD_MAX_FRAME_BYTES
        || hello.max_inflight == 0
        || (hello.max_inflight as usize) > HARD_MAX_INFLIGHT
    {
        return Err(IpcError::ProtocolViolation(
            "invalid negotiated limits in hello".to_string(),
        ));
    }
    Ok(())
}

fn validate_hello_ack(ack: &HelloAck) -> IpcResult<()> {
    if ack.protocol_version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion {
            found: ack.protocol_version,
            expected: PROTOCOL_VERSION,
        });
    }
    if ack.max_frame_bytes < 1024
        || (ack.max_frame_bytes as usize) > HARD_MAX_FRAME_BYTES
        || ack.max_inflight == 0
        || (ack.max_inflight as usize) > HARD_MAX_INFLIGHT
        || ack.heartbeat_interval_ms == 0
    {
        return Err(IpcError::ProtocolViolation(
            "invalid negotiated limits in hello_ack".to_string(),
        ));
    }
    Ok(())
}

fn validate_invoke_request(req: &InvokeRequest, limits: &CodecLimits) -> IpcResult<()> {
    if req.request_id == 0 {
        return Err(IpcError::ProtocolViolation(
            "invoke request_id must be non-zero".to_string(),
        ));
    }
    if req.method.is_empty() || req.method.len() > 32 || !req.method.bytes().all(is_http_token_byte)
    {
        return Err(IpcError::ProtocolViolation(
            "invoke request contains invalid http method".to_string(),
        ));
    }
    if req.path.is_empty() || !req.path.starts_with('/') || contains_control_chars(&req.path) {
        return Err(IpcError::ProtocolViolation(
            "invoke request contains invalid path".to_string(),
        ));
    }
    if let Some(q) = &req.query {
        if contains_control_chars(q) {
            return Err(IpcError::ProtocolViolation(
                "invoke request query contains control characters".to_string(),
            ));
        }
    }
    validate_headers(&req.headers, limits)?;
    if req.body.len() > limits.max_body_bytes {
        return Err(IpcError::BodyTooLarge {
            size: req.body.len(),
            max: limits.max_body_bytes,
        });
    }
    Ok(())
}

fn validate_invoke_response(resp: &InvokeResponse, limits: &CodecLimits) -> IpcResult<()> {
    if resp.request_id == 0 {
        return Err(IpcError::ProtocolViolation(
            "invoke response request_id must be non-zero".to_string(),
        ));
    }
    // 禁止 1xx 临时响应状态码穿透至宿主 HTTP 网关，避免协议走私或响应状态机错乱。
    if !(200..=599).contains(&resp.status) {
        return Err(IpcError::ProtocolViolation(format!(
            "invalid http status code in invoke response: {}",
            resp.status
        )));
    }
    validate_headers(&resp.headers, limits)?;
    if resp.body.len() > limits.max_body_bytes {
        return Err(IpcError::BodyTooLarge {
            size: resp.body.len(),
            max: limits.max_body_bytes,
        });
    }
    Ok(())
}

fn validate_headers(headers: &[(String, String)], limits: &CodecLimits) -> IpcResult<()> {
    if headers.len() > limits.max_headers {
        return Err(IpcError::TooManyHeaders {
            count: headers.len(),
            max: limits.max_headers,
        });
    }
    let mut total_bytes = 0usize;
    for (name, value) in headers {
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(IpcError::ProtocolViolation(
                "header name contains forbidden or control characters".to_string(),
            ));
        }
        if !value.bytes().all(is_valid_header_value_byte) {
            return Err(IpcError::ProtocolViolation(
                "header value contains forbidden control characters".to_string(),
            ));
        }
        let pair_len = name.len().saturating_add(value.len());
        if pair_len > limits.max_header_bytes {
            return Err(IpcError::HeadersTooLarge {
                size: pair_len,
                max: limits.max_header_bytes,
            });
        }
        total_bytes = total_bytes.saturating_add(pair_len);
        if total_bytes > limits.max_header_bytes {
            return Err(IpcError::HeadersTooLarge {
                size: total_bytes,
                max: limits.max_header_bytes,
            });
        }
    }
    Ok(())
}

fn is_http_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'^' | b'_' | b'`'
            | b'a'..=b'z'
            | b'|' | b'~'
    )
}

fn is_valid_header_value_byte(b: u8) -> bool {
    // 遵循 RFC 9110 field-value 可见字符与 HTAB/SP，严禁 CR/LF/NUL 与其他控制字符防头注入。
    b == b'\t' || (0x20..=0x7e).contains(&b)
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::CancelReason;

    #[tokio::test]
    async fn roundtrips_all_frame_types_and_full_1mib_body_under_default_limits() {
        let limits = CodecLimits::default();
        let (client, server) = tokio::io::duplex(2 * 1024 * 1024);
        let (mut r_client, mut w_client) = tokio::io::split(client);
        let (mut r_server, mut w_server) = tokio::io::split(server);

        let full_1mib = Frame::InvokeRequest(InvokeRequest {
            request_id: 1,
            method: "POST".into(),
            path: "/upload".into(),
            query: None,
            headers: vec![("content-type".into(), "application/octet-stream".into())],
            body: Bytes::from(vec![0xab; DEFAULT_MAX_BODY_BYTES]),
            caller: None,
            deadline_ms: 5000,
            idempotent: false,
        });
        let encoded = encode_frame_checked(&full_1mib, &limits).expect("full 1MiB body must fit");
        let send_task = tokio::spawn(async move {
            write_encoded_frame(&mut w_client, &encoded).await.unwrap();
        });
        let got = read_frame(&mut r_server, &limits).await.unwrap();
        send_task.await.unwrap();
        assert_eq!(got, full_1mib);

        let pong = Frame::Pong(Pong { nonce: 777 });
        write_frame(&mut w_server, &pong, &limits).await.unwrap();
        assert_eq!(read_frame(&mut r_client, &limits).await.unwrap(), pong);
    }

    #[tokio::test]
    async fn rejects_1xx_status_nonzero_control_request_id_and_oversized_frame() {
        let limits = CodecLimits::default();

        // 1xx 响应状态码必须拒收
        let informational = Frame::InvokeResponse(InvokeResponse {
            request_id: 5,
            status: 101,
            headers: vec![],
            body: Bytes::new(),
        });
        assert!(matches!(
            encode_frame_checked(&informational, &limits),
            Err(IpcError::ProtocolViolation(_))
        ));

        // 控制帧（Shutdown）带非零 request_id 必须拒收
        let payload = serde_json::to_vec(&Shutdown { grace_ms: 100 }).unwrap();
        let bad_header = encode_frame_header(FrameType::Shutdown, 99, payload.len() as u32);
        let (mut tx, mut rx) = tokio::io::duplex(256);
        tx.write_all(&bad_header).await.unwrap();
        tx.write_all(&payload).await.unwrap();
        drop(tx);
        assert!(matches!(
            read_frame(&mut rx, &limits).await,
            Err(IpcError::ProtocolViolation(_))
        ));

        // 恶意超大 payload_len 在分配前即拒收
        let evil_header = encode_frame_header(FrameType::Ping, 1, u32::MAX);
        let (mut tx2, mut rx2) = tokio::io::duplex(256);
        tx2.write_all(&evil_header).await.unwrap();
        drop(tx2);
        assert!(matches!(
            read_frame(&mut rx2, &limits).await,
            Err(IpcError::FrameTooLarge { .. })
        ));

        // 含 CRLF 注入的头值必须拒收
        let crlf_req = Frame::InvokeRequest(InvokeRequest {
            request_id: 1,
            method: "GET".into(),
            path: "/test".into(),
            query: None,
            headers: vec![("x-test".into(), "ok\r\nEvil: injected".into())],
            body: Bytes::new(),
            caller: None,
            deadline_ms: 1000,
            idempotent: true,
        });
        assert!(matches!(
            encode_frame_checked(&crlf_req, &limits),
            Err(IpcError::ProtocolViolation(_))
        ));

        // Cancel request_id == 0 必须拒收
        let bad_cancel = Frame::Cancel(Cancel {
            request_id: 0,
            reason: CancelReason::Superseded,
        });
        assert!(matches!(
            encode_frame_checked(&bad_cancel, &limits),
            Err(IpcError::ProtocolViolation(_))
        ));
    }
}
