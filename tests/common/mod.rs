//! 真实 TCP 集成测试公共连接与报文辅助工具。
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use http_body::{Body as HttpBody, Frame};
use serde_json::Value;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::Interval;

use kastron::{KastronApp, KastronServer};

pub type HmacSha256 = Hmac<Sha256>;
pub const WEBHOOK_SECRET: &[u8] = b"whsec_integration_test_key_01";

pub struct RunningServer {
    pub addr: SocketAddr,
    pub app: KastronApp,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<io::Result<()>>,
}

impl RunningServer {
    pub async fn spawn(app: KastronApp) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral loopback listener");
        let addr = listener.local_addr().expect("read local addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let app_for_server = app.clone();
        let handle = tokio::spawn(async move {
            KastronServer::new(listener, app_for_server)
                .drain_timeout(Duration::from_secs(2))
                .run_with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
        Self {
            addr,
            app,
            shutdown_tx: Some(shutdown_tx),
            handle,
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let res = tokio::time::timeout(Duration::from_secs(3), self.handle)
            .await
            .expect("server shutdown timeout")
            .expect("server task join");
        assert!(res.is_ok(), "server exited with error: {res:?}");
    }
}

pub struct RawHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "response body is not JSON ({e}): {:?}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn allow_methods(&self) -> BTreeSet<String> {
        assert!(
            self.headers.contains_key(header::ALLOW),
            "expected Allow header on response"
        );
        let mut set = BTreeSet::new();
        for hv in self.headers.get_all(header::ALLOW) {
            let raw = hv.to_str().expect("Allow header must be valid ASCII");
            for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let upper = tok.to_ascii_uppercase();
                assert!(
                    set.insert(upper.clone()),
                    "duplicate method '{upper}' in Allow header: {raw:?}"
                );
            }
        }
        set
    }
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_http_head(raw_head: &[u8]) -> io::Result<(StatusCode, HeaderMap)> {
    let head_str = std::str::from_utf8(raw_head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP response head"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected HTTP response version: {version:?}"),
        ));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("malformed HTTP status code: {code_str:?}"),
        ));
    }
    let code: u16 = code_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;
    let status = StatusCode::from_u16(code)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "out-of-range HTTP status"))?;

    let mut headers = HeaderMap::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed HTTP response header line: {line:?}"),
            ));
        };
        let hn = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP response header name: {name:?}"),
            )
        })?;
        let hv = HeaderValue::from_str(value.trim()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP response header value for {name:?}"),
            )
        })?;
        headers.append(hn, hv);
    }

    Ok((status, headers))
}

fn is_chunked_encoding(headers: &HeaderMap) -> bool {
    headers.get_all(header::TRANSFER_ENCODING).iter().any(|v| {
        v.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        })
    })
}

fn parse_strict_content_length(headers: &HeaderMap) -> io::Result<Option<usize>> {
    let mut expected = None;
    for val in headers.get_all(header::CONTENT_LENGTH) {
        let s = val
            .to_str()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length"))?
            .trim();
        let len = s.parse::<usize>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-numeric Content-Length")
        })?;
        if let Some(prev) = expected {
            if prev != len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting Content-Length headers in response",
                ));
            }
        } else {
            expected = Some(len);
        }
    }
    Ok(expected)
}

fn try_decode_chunked(buf: &[u8]) -> io::Result<Option<(Vec<u8>, usize)>> {
    let mut pos = 0usize;
    let mut decoded = Vec::new();
    loop {
        let Some(rel_crlf) = find_subslice(&buf[pos..], b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&buf[pos..pos + rel_crlf])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk size"))?;
        let hex_str = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_str, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk hex size"))?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            if buf[pos..].starts_with(b"\r\n") {
                return Ok(Some((decoded, pos + 2)));
            }
            if let Some(trailer_end) = find_subslice(&buf[pos..], b"\r\n\r\n") {
                return Ok(Some((decoded, pos + trailer_end + 4)));
            }
            return Ok(None);
        }

        if buf.len() < pos + chunk_len + 2 {
            return Ok(None);
        }
        if &buf[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        decoded.extend_from_slice(&buf[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

/// 在复用或非关闭连接上严格解析单条 HTTP/1.x 响应，并留存后续管线字节到 `carry_buf`。
pub async fn read_keepalive_http_response(
    stream: &mut TcpStream,
    carry_buf: &mut Vec<u8>,
    is_head: bool,
) -> io::Result<RawHttpResponse> {
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_subslice(carry_buf, b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before HTTP response headers completed",
            ));
        }
        carry_buf.extend_from_slice(&tmp[..n]);
    };

    let (status, headers) = parse_http_head(&carry_buf[..header_end])?;
    carry_buf.drain(..header_end + 4);

    if is_head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        // RFC 9110 §9.3.2：HEAD 响应不得携带消息体；留存缓冲内必须无紧随其后的异常响应体字节。
        if is_head && !carry_buf.is_empty() {
            let preview = String::from_utf8_lossy(carry_buf).into_owned();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HEAD response leaked trailing body bytes: {preview:?}"),
            ));
        }
        return Ok(RawHttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    if is_chunked_encoding(&headers) {
        loop {
            if let Some((decoded, consumed)) = try_decode_chunked(carry_buf)? {
                carry_buf.drain(..consumed);
                return Ok(RawHttpResponse {
                    status,
                    headers,
                    body: decoded,
                });
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before chunked response completed",
                ));
            }
            carry_buf.extend_from_slice(&tmp[..n]);
        }
    }

    if let Some(cl) = parse_strict_content_length(&headers)? {
        while carry_buf.len() < cl {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "EOF before Content-Length ({cl}) completed: got {} bytes",
                        carry_buf.len()
                    ),
                ));
            }
            carry_buf.extend_from_slice(&tmp[..n]);
        }
        let body = carry_buf.drain(..cl).collect();
        return Ok(RawHttpResponse {
            status,
            headers,
            body,
        });
    }

    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        carry_buf.extend_from_slice(&tmp[..n]);
    }
    let body = std::mem::take(carry_buf);
    Ok(RawHttpResponse {
        status,
        headers,
        body,
    })
}

pub async fn read_http_response(
    stream: &mut TcpStream,
    is_head: bool,
) -> io::Result<RawHttpResponse> {
    let mut buf = Vec::with_capacity(1024);
    read_keepalive_http_response(stream, &mut buf, is_head).await
}

/// 读取 `Connection: close` 请求的完整响应直至 TCP EOF，校验 HEAD 零体输出与无多余尾部字节。
pub async fn read_http_response_until_eof(
    stream: &mut TcpStream,
    is_head: bool,
) -> io::Result<RawHttpResponse> {
    let mut buf = Vec::with_capacity(1024);
    let resp = read_keepalive_http_response(stream, &mut buf, is_head).await?;

    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    if !buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected {} trailing bytes on wire (is_head={is_head}): {:?}",
                buf.len(),
                String::from_utf8_lossy(&buf)
            ),
        ));
    }

    Ok(resp)
}

fn raw_request_asks_close(raw_req: &[u8]) -> bool {
    let head_end = find_subslice(raw_req, b"\r\n\r\n").unwrap_or(raw_req.len());
    let head = &raw_req[..head_end];
    head.split(|&b| b == b'\n').any(|line| {
        let trimmed = line.trim_ascii();
        if let Some((k, v)) = trimmed
            .iter()
            .position(|&b| b == b':')
            .map(|idx| (&trimmed[..idx], &trimmed[idx + 1..]))
        {
            k.trim_ascii().eq_ignore_ascii_case(b"connection")
                && v.split(|&b| b == b',')
                    .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"close"))
        } else {
            false
        }
    })
}

pub async fn send_raw(addr: SocketAddr, raw_req: &[u8], is_head: bool) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to KastronServer");
    stream
        .write_all(raw_req)
        .await
        .expect("write raw HTTP request");
    stream.flush().await.expect("flush raw HTTP request");
    let expect_eof = raw_request_asks_close(raw_req);
    tokio::time::timeout(Duration::from_secs(3), async {
        if expect_eof {
            read_http_response_until_eof(&mut stream, is_head).await
        } else {
            read_http_response(&mut stream, is_head).await
        }
    })
    .await
    .expect("HTTP response timeout")
    .expect("read HTTP response")
}

pub async fn send_simple(addr: SocketAddr, method: &str, target: &str) -> RawHttpResponse {
    let raw = format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    send_raw(addr, raw.as_bytes(), method.eq_ignore_ascii_case("HEAD")).await
}

pub async fn wait_active_zero(app: &KastronApp) {
    for _ in 0..100 {
        if app.active_requests() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        app.active_requests(),
        0,
        "expected active_requests to return to 0"
    );
}

pub fn sign_webhook(target: &str, body: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut mac = HmacSha256::new_from_slice(WEBHOOK_SECRET).expect("HMAC key valid");
    mac.update(target.as_bytes());
    mac.update(b"\n");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    let mut out = String::with_capacity(64);
    for b in tag {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let s = raw.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
        let hi = match chunk[0] {
            b'0'..=b'9' => chunk[0] - b'0',
            b'a'..=b'f' => chunk[0] - b'a' + 10,
            b'A'..=b'F' => chunk[0] - b'A' + 10,
            _ => return None,
        };
        let lo = match chunk[1] {
            b'0'..=b'9' => chunk[1] - b'0',
            b'a'..=b'f' => chunk[1] - b'a' + 10,
            b'A'..=b'F' => chunk[1] - b'A' + 10,
            _ => return None,
        };
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

pub struct TickStreamBody {
    pub first_sent: bool,
    pub interval: Interval,
}

impl HttpBody for TickStreamBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.first_sent {
            self.first_sent = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"first-chunk\n")))));
        }
        match self.interval.poll_tick(cx) {
            Poll::Ready(_) => Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"tick\n"))))),
            Poll::Pending => Poll::Pending,
        }
    }
}
