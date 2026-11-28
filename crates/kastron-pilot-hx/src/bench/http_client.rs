use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;

/// 最小化 HTTP/1.1 响应视图。
#[derive(Clone, Debug)]
pub(crate) struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header_ignore_case(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn set_cookie_value(&self, cookie_name: &str) -> Option<String> {
        for (k, v) in &self.headers {
            if !k.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let first_pair = v.split(';').next().unwrap_or_default().trim();
            if let Some((name, val)) = first_pair.split_once('=') {
                if name.trim() == cookie_name {
                    return Some(val.trim().to_owned());
                }
            }
        }
        None
    }

    fn wants_close(&self) -> bool {
        self.header_ignore_case("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"))
    }
}

/// 基于原生 `tokio::net::TcpStream` 的零 `unsafe` 异步 HTTP/1.1 Keep-Alive 客户端。
///
/// 安全约束：严禁自动重发已写出字节的非幂等请求（如 `POST`/`PUT`/`PATCH`/`DELETE`），
/// 仅对幂等方法（`GET`/`HEAD`/`OPTIONS`）在复用连接尚未收到任何响应字节即断开时允许重连重试一次，
/// 并独立统计首次断连与重连次数。
pub(crate) struct KeepAliveClient {
    addr: SocketAddr,
    timeout: Duration,
    stream: Option<TcpStream>,
    read_buf: Vec<u8>,
    has_ever_connected: bool,
    initial_disconnects: u64,
    reconnects: u64,
}

impl KeepAliveClient {
    pub fn new(addr: SocketAddr, request_timeout: Duration) -> Self {
        Self {
            addr,
            timeout: request_timeout,
            stream: None,
            read_buf: Vec::with_capacity(4096),
            has_ever_connected: false,
            initial_disconnects: 0,
            reconnects: 0,
        }
    }

    pub fn disconnect_stats(&self) -> (u64, u64) {
        (self.initial_disconnects, self.reconnects)
    }

    pub async fn send(
        &mut self,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, String> {
        let raw_req = encode_request(self.addr, method, path, extra_headers, body);
        let deadline = Instant::now() + self.timeout;
        let is_idempotent = is_idempotent_method(method);

        let had_existing = self.stream.is_some();
        match self.send_once(&raw_req, deadline).await {
            Ok(resp) => Ok(resp),
            Err(SendError::StaleConnection { wrote_any_bytes }) => {
                self.initial_disconnects = self.initial_disconnects.saturating_add(1);
                self.reset_connection();
                // 严禁自动重发已写出字节的非幂等请求，避免制造重复副作用或隐藏服务端中断。
                if had_existing && (is_idempotent || !wrote_any_bytes) {
                    self.send_once(&raw_req, deadline)
                        .await
                        .map_err(SendError::into_message)
                } else {
                    Err("connection closed before receiving response".to_owned())
                }
            }
            Err(err) => {
                self.reset_connection();
                Err(err.into_message())
            }
        }
    }

    fn reset_connection(&mut self) {
        self.stream = None;
        self.read_buf.clear();
    }

    async fn ensure_connected(&mut self, deadline: Instant) -> Result<(), SendError> {
        if self.stream.is_some() {
            return Ok(());
        }
        let rem = remaining_duration(deadline)?;
        let stream = timeout(rem, TcpStream::connect(self.addr))
            .await
            .map_err(|_| SendError::Fatal("tcp connect timed out".to_owned()))?
            .map_err(|e| SendError::Fatal(format!("tcp connect failed: {e}")))?;
        let _ = stream.set_nodelay(true);
        if self.has_ever_connected {
            self.reconnects = self.reconnects.saturating_add(1);
        } else {
            self.has_ever_connected = true;
        }
        self.stream = Some(stream);
        self.read_buf.clear();
        Ok(())
    }

    async fn send_once(
        &mut self,
        raw_req: &[u8],
        deadline: Instant,
    ) -> Result<HttpResponse, SendError> {
        self.ensure_connected(deadline).await?;
        let stream = self
            .stream
            .as_ref()
            .ok_or_else(|| SendError::Fatal("missing tcp stream".to_owned()))?;

        write_all_with_deadline(stream, raw_req, deadline).await?;
        let resp = read_http_response(stream, &mut self.read_buf, deadline).await?;
        if resp.wants_close() {
            self.reset_connection();
        }
        Ok(resp)
    }
}

fn is_idempotent_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

enum SendError {
    StaleConnection { wrote_any_bytes: bool },
    Fatal(String),
}

impl SendError {
    fn into_message(self) -> String {
        match self {
            Self::StaleConnection { .. } => {
                "connection closed before receiving response".to_owned()
            }
            Self::Fatal(msg) => msg,
        }
    }
}

fn remaining_duration(deadline: Instant) -> Result<Duration, SendError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(SendError::Fatal("http request timed out".to_owned()));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn encode_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let body_bytes = body.unwrap_or(&[]);
    let mut out = Vec::with_capacity(256 + body_bytes.len());
    let header_head =
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: keep-alive\r\n");
    out.extend_from_slice(header_head.as_bytes());
    for (k, v) in extra_headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !body_bytes.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        let len_line = format!("Content-Length: {}\r\n", body_bytes.len());
        out.extend_from_slice(len_line.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body_bytes);
    out
}

async fn write_all_with_deadline(
    stream: &TcpStream,
    mut data: &[u8],
    deadline: Instant,
) -> Result<(), SendError> {
    let mut wrote_any_bytes = false;
    while !data.is_empty() {
        let rem = remaining_duration(deadline)?;
        timeout(rem, stream.writable())
            .await
            .map_err(|_| SendError::Fatal("tcp write timed out".to_owned()))?
            .map_err(|_| SendError::StaleConnection { wrote_any_bytes })?;
        match stream.try_write(data) {
            Ok(0) => return Err(SendError::StaleConnection { wrote_any_bytes }),
            Ok(n) => {
                wrote_any_bytes = true;
                data = &data[n..];
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Err(SendError::StaleConnection { wrote_any_bytes });
            }
            Err(err) => return Err(SendError::Fatal(format!("tcp write error: {err}"))),
        }
    }
    Ok(())
}

async fn read_more(
    stream: &TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
    received_any_bytes: bool,
) -> Result<usize, SendError> {
    let mut tmp = [0u8; 4096];
    loop {
        let rem = remaining_duration(deadline)?;
        timeout(rem, stream.readable())
            .await
            .map_err(|_| SendError::Fatal("tcp read timed out".to_owned()))?
            .map_err(|e| SendError::Fatal(format!("tcp readable failed: {e}")))?;

        match stream.try_read(&mut tmp) {
            Ok(0) => {
                if !received_any_bytes {
                    return Err(SendError::StaleConnection {
                        wrote_any_bytes: true,
                    });
                }
                return Ok(0);
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                return Ok(n);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if !received_any_bytes
                    && matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) =>
            {
                return Err(SendError::StaleConnection {
                    wrote_any_bytes: true,
                });
            }
            Err(err) => return Err(SendError::Fatal(format!("tcp read error: {err}"))),
        }
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_http_response(
    stream: &TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<HttpResponse, SendError> {
    let header_end = loop {
        if let Some(pos) = find_subsequence(buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(SendError::Fatal("response headers too large".to_owned()));
        }
        let received_any = !buf.is_empty();
        let n = read_more(stream, buf, deadline, received_any).await?;
        if n == 0 {
            return Err(SendError::Fatal(
                "unexpected EOF while reading response headers".to_owned(),
            ));
        }
    };

    let header_bytes = &buf[..header_end];
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| SendError::Fatal("non-utf8 response headers".to_owned()))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| SendError::Fatal("missing HTTP status line".to_owned()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| SendError::Fatal(format!("invalid status line: {status_line}")))?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let k = name.trim().to_owned();
            let v = val.trim().to_owned();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((k, v));
        }
    }

    buf.drain(..header_end + 4);

    let body = if is_chunked {
        read_chunked_body(stream, buf, deadline).await?
    } else if let Some(len) = content_length {
        if len > MAX_RESPONSE_BODY_BYTES {
            return Err(SendError::Fatal("response body exceeds limit".to_owned()));
        }
        while buf.len() < len {
            let n = read_more(stream, buf, deadline, true).await?;
            if n == 0 {
                return Err(SendError::Fatal(
                    "unexpected EOF while reading response body".to_owned(),
                ));
            }
        }
        buf.drain(..len).collect()
    } else if matches!(status, 204 | 304) || (100..200).contains(&status) {
        Vec::new()
    } else {
        loop {
            if buf.len() > MAX_RESPONSE_BODY_BYTES {
                return Err(SendError::Fatal("response body exceeds limit".to_owned()));
            }
            let n = read_more(stream, buf, deadline, true).await?;
            if n == 0 {
                break;
            }
        }
        std::mem::take(buf)
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

async fn read_chunked_body(
    stream: &TcpStream,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, SendError> {
    let mut out = Vec::new();
    loop {
        let size_end = loop {
            if let Some(pos) = find_subsequence(buf, b"\r\n") {
                break pos;
            }
            let n = read_more(stream, buf, deadline, true).await?;
            if n == 0 {
                return Err(SendError::Fatal("unexpected EOF in chunk size".to_owned()));
            }
        };
        let size_line = std::str::from_utf8(&buf[..size_end])
            .map_err(|_| SendError::Fatal("invalid utf8 chunk size".to_owned()))?;
        let hex_part = size_line.split(';').next().unwrap_or_default().trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| SendError::Fatal(format!("invalid chunk size: {hex_part}")))?;
        buf.drain(..size_end + 2);

        if chunk_size == 0 {
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    break;
                }
                if let Some(pos) = find_subsequence(buf, b"\r\n\r\n") {
                    buf.drain(..pos + 4);
                    break;
                }
                let n = read_more(stream, buf, deadline, true).await?;
                if n == 0 {
                    break;
                }
            }
            break;
        }

        if out.len().saturating_add(chunk_size) > MAX_RESPONSE_BODY_BYTES {
            return Err(SendError::Fatal(
                "chunked response exceeds limit".to_owned(),
            ));
        }
        let needed = chunk_size + 2;
        while buf.len() < needed {
            let n = read_more(stream, buf, deadline, true).await?;
            if n == 0 {
                return Err(SendError::Fatal("unexpected EOF in chunk data".to_owned()));
            }
        }
        out.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..needed);
    }
    Ok(out)
}
