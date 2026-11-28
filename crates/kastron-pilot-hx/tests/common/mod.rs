use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use tokio::net::TcpStream;

pub struct TempDbGuard {
    pub dir: PathBuf,
    pub db_path: PathBuf,
}

impl TempDbGuard {
    pub fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("kastron_pilot_hx_e2e_{label}_{pid}_{id}"));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("pilot_e2e.sqlite");
        Self { dir, db_path }
    }
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl RawHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("invalid JSON body ({e}): {}", self.body))
    }
}

async fn write_all_tcp(stream: &TcpStream, mut data: &[u8]) {
    while !data.is_empty() {
        stream.writable().await.expect("tcp writable");
        match stream.try_write(data) {
            Ok(0) => panic!("unexpected zero-byte tcp write"),
            Ok(n) => data = &data[n..],
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => panic!("tcp write failed: {err}"),
        }
    }
}

async fn read_to_end_tcp(stream: &TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        stream.readable().await.expect("tcp readable");
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => panic!("tcp read failed: {err}"),
        }
    }
    out
}

pub async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> RawHttpResponse {
    let stream = TcpStream::connect(addr).await.expect("connect test server");
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    write_all_tcp(&stream, req.as_bytes()).await;
    if !body_bytes.is_empty() {
        write_all_tcp(&stream, body_bytes).await;
    }

    let raw = read_to_end_tcp(&stream).await;
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> RawHttpResponse {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http header terminator");
    let head = std::str::from_utf8(&raw[..sep]).expect("utf8 head");
    let mut body_bytes = &raw[sep + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let decoded_body = if is_chunked {
        let mut out = Vec::new();
        while !body_bytes.is_empty() {
            let line_end = body_bytes
                .windows(2)
                .position(|w| w == b"\r\n")
                .expect("chunk size line");
            let size_str = std::str::from_utf8(&body_bytes[..line_end])
                .expect("chunk size utf8")
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let size = usize::from_str_radix(size_str, 16).expect("hex chunk size");
            body_bytes = &body_bytes[line_end + 2..];
            if size == 0 {
                break;
            }
            out.extend_from_slice(&body_bytes[..size]);
            body_bytes = &body_bytes[size + 2..];
        }
        out
    } else {
        body_bytes.to_vec()
    };

    RawHttpResponse {
        status,
        headers,
        body: String::from_utf8(decoded_body).expect("utf8 body"),
    }
}

pub fn assert_hx_error_envelope(resp: &RawHttpResponse, expected_status: u16) -> Value {
    assert_eq!(
        resp.status, expected_status,
        "unexpected status {}, body={}",
        resp.status, resp.body
    );
    assert!(
        resp.header("x-request-id")
            .is_some_and(|v| v.starts_with("req_")),
        "missing x-request-id header in error response"
    );
    let json = resp.json();
    assert_eq!(json["success"], false);
    assert!(
        json["error"]["code"]
            .as_str()
            .is_some_and(|c| !c.is_empty()),
        "missing error.code: {json}"
    );
    assert!(
        json["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "missing error.message: {json}"
    );
    assert!(
        json["request_id"].as_str().is_some_and(|id| !id.is_empty()),
        "missing request_id: {json}"
    );
    json
}

#[allow(dead_code)]
pub fn extract_cookie_token(set_cookie: &str, name: &str) -> String {
    let prefix = format!("{name}=");
    let first_pair = set_cookie.split(';').next().expect("cookie key=value");
    first_pair
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("expected cookie {name} in {set_cookie}"))
        .to_owned()
}
