use http::{HeaderMap, Method, StatusCode};

use crate::error::{ClusterError, ClusterResult};
use crate::protocol::headers::extract_connection_tokens_raw;

/// 集群 v1 线协议能力分类项。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolCapability {
    /// 有限大小的 HTTP/1.1 请求与响应（受 `max_body_bytes` 与 `deadline_ms` 硬约束）。
    Http1Finite,
    /// HTTP 协议升级（`Upgrade` / `Connection: upgrade` / `CONNECT` / `101 Switching Protocols`）。
    Upgrade,
    /// WebSocket 升级隧道。
    WebSocket,
    /// Server-Sent Events 无界事件流（`text/event-stream`）。
    SseStreaming,
    /// HTTP Trailers（`Trailer` 头 / `TE: trailers` / 实际分块尾随头）。
    HttpTrailers,
}

/// 单项能力在协议矩阵中的处理策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityPolicy {
    Supported,
    Reject {
        kind: &'static str,
        status: u16,
        reason: &'static str,
    },
}

/// 显式冻结的集群 v1 协议支持矩阵。
///
/// L1 仅承诺有界 `Http1Finite` 请求/响应；Upgrade/WebSocket、SSE 无界流与 HTTP Trailers
/// 均必须在头清洗**之前**针对原始未清洗头检测并显式拒绝（默认 `501`，Upgrade 可选 `426`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupportMatrix {
    pub upgrade_reject_status: u16,
}

impl Default for SupportMatrix {
    fn default() -> Self {
        Self::v1_frozen()
    }
}

impl SupportMatrix {
    /// 冻结的 v1 默认支持矩阵（不支持的协议统一返回 `501 Not Implemented`）。
    pub const fn v1_frozen() -> Self {
        Self {
            upgrade_reject_status: 501,
        }
    }

    /// 构造在拒绝 `Upgrade`/`WebSocket` 时返回 `426 Upgrade Required` 的矩阵配置。
    pub const fn with_upgrade_status(mut self, status: u16) -> Self {
        self.upgrade_reject_status = match status {
            426 => 426,
            _ => 501,
        };
        self
    }

    pub const fn policy_for(&self, capability: ProtocolCapability) -> CapabilityPolicy {
        match capability {
            ProtocolCapability::Http1Finite => CapabilityPolicy::Supported,
            ProtocolCapability::Upgrade => CapabilityPolicy::Reject {
                kind: "upgrade",
                status: self.upgrade_reject_status,
                reason: "HTTP protocol upgrade is not supported in cluster v1",
            },
            ProtocolCapability::WebSocket => CapabilityPolicy::Reject {
                kind: "websocket",
                status: self.upgrade_reject_status,
                reason: "WebSocket tunneling is not supported in cluster v1",
            },
            ProtocolCapability::SseStreaming => CapabilityPolicy::Reject {
                kind: "sse_streaming",
                status: 501,
                reason: "SSE streaming is not supported in cluster v1 L1 finite tunnel",
            },
            ProtocolCapability::HttpTrailers => CapabilityPolicy::Reject {
                kind: "http_trailers",
                status: 501,
                reason: "HTTP trailers are not supported in cluster v1",
            },
        }
    }

    /// 在头清洗前预检入站 `HeaderMap` 是否落在 v1 支持矩阵内。
    pub fn check_request(&self, method: &Method, headers: &HeaderMap) -> ClusterResult<()> {
        self.check_raw_request(
            method.as_str(),
            headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_bytes())),
        )
    }

    /// 在头清洗前预检原始 `(name, bytes)` 请求头（含 lossy UTF-8 防 `obs-text` 藏匿 `upgrade`/`trailers`）。
    pub fn check_raw_request<'a, I>(&self, method: &str, headers: I) -> ClusterResult<()>
    where
        I: IntoIterator<Item = (&'a str, &'a [u8])>,
    {
        if method.eq_ignore_ascii_case("CONNECT") {
            return self.reject(ProtocolCapability::Upgrade);
        }

        let raw: Vec<(&'a str, &'a [u8])> = headers.into_iter().collect();
        let conn_tokens = extract_connection_tokens_raw(raw.iter().copied());

        for &(name, val_bytes) in &raw {
            if name.eq_ignore_ascii_case("upgrade") {
                let val_lossy = String::from_utf8_lossy(val_bytes).to_ascii_lowercase();
                if val_lossy.contains("websocket") {
                    return self.reject(ProtocolCapability::WebSocket);
                }
                return self.reject(ProtocolCapability::Upgrade);
            }
            if name.eq_ignore_ascii_case("accept") && contains_event_stream(val_bytes) {
                return self.reject(ProtocolCapability::SseStreaming);
            }
            if name.eq_ignore_ascii_case("trailer") {
                return self.reject(ProtocolCapability::HttpTrailers);
            }
            if name.eq_ignore_ascii_case("te") && contains_trailers_token(val_bytes) {
                return self.reject(ProtocolCapability::HttpTrailers);
            }
        }

        if conn_tokens.iter().any(|token| token == "upgrade") {
            return self.reject(ProtocolCapability::Upgrade);
        }

        Ok(())
    }

    /// 在头清洗前预检原始 `(name, bytes)` 响应头（检测 `101`、`Upgrade`、`Connection: upgrade`、`text/event-stream`、`Trailer`）。
    pub fn check_raw_response<'a, I>(&self, status: u16, headers: I) -> ClusterResult<()>
    where
        I: IntoIterator<Item = (&'a str, &'a [u8])>,
    {
        if status == StatusCode::SWITCHING_PROTOCOLS.as_u16() {
            return self.reject(ProtocolCapability::Upgrade);
        }
        let raw: Vec<(&'a str, &'a [u8])> = headers.into_iter().collect();
        let conn_tokens = extract_connection_tokens_raw(raw.iter().copied());

        for &(name, val_bytes) in &raw {
            if name.eq_ignore_ascii_case("content-type") && contains_event_stream(val_bytes) {
                return self.reject(ProtocolCapability::SseStreaming);
            }
            if name.eq_ignore_ascii_case("trailer") {
                return self.reject(ProtocolCapability::HttpTrailers);
            }
            if name.eq_ignore_ascii_case("upgrade") {
                let val_lossy = String::from_utf8_lossy(val_bytes).to_ascii_lowercase();
                if val_lossy.contains("websocket") {
                    return self.reject(ProtocolCapability::WebSocket);
                }
                return self.reject(ProtocolCapability::Upgrade);
            }
        }

        if conn_tokens.iter().any(|token| token == "upgrade") {
            return self.reject(ProtocolCapability::Upgrade);
        }

        Ok(())
    }

    /// 预检响应 `HeaderMap`（必须在响应头清洗前调用）。
    pub fn check_response_header_map(&self, status: u16, headers: &HeaderMap) -> ClusterResult<()> {
        self.check_raw_response(
            status,
            headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_bytes())),
        )
    }

    /// 预检 `(String, String)` 响应头列表（必须在响应头清洗前调用）。
    pub fn check_response(&self, status: u16, headers: &[(String, String)]) -> ClusterResult<()> {
        self.check_raw_response(
            status,
            headers.iter().map(|(k, v)| (k.as_str(), v.as_bytes())),
        )
    }

    /// 在检测到 HTTP chunked body 实际携带尾随 trailers 帧时返回结构化拒绝错误。
    pub fn reject_trailers(&self) -> ClusterResult<()> {
        self.reject(ProtocolCapability::HttpTrailers)
    }

    fn reject(&self, capability: ProtocolCapability) -> ClusterResult<()> {
        match self.policy_for(capability) {
            CapabilityPolicy::Supported => Ok(()),
            CapabilityPolicy::Reject {
                kind,
                status,
                reason,
            } => Err(ClusterError::UnsupportedProtocol {
                kind,
                status,
                detail: reason.to_string(),
            }),
        }
    }
}

/// 使用默认 v1 冻结矩阵执行请求预检（清洗前调用）。
pub fn check_request_supported(method: &Method, headers: &HeaderMap) -> ClusterResult<()> {
    SupportMatrix::v1_frozen().check_request(method, headers)
}

/// 使用默认 v1 冻结矩阵对字符串头列表执行请求预检（清洗前调用）。
pub fn check_raw_request_supported(
    method: &str,
    headers: &[(String, String)],
) -> ClusterResult<()> {
    SupportMatrix::v1_frozen().check_raw_request(
        method,
        headers.iter().map(|(k, v)| (k.as_str(), v.as_bytes())),
    )
}

/// 使用默认 v1 冻结矩阵对原始字节头列表执行请求预检（清洗前调用）。
pub fn check_raw_request_bytes_supported<'a, I>(method: &str, headers: I) -> ClusterResult<()>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    SupportMatrix::v1_frozen().check_raw_request(method, headers)
}

/// 使用默认 v1 冻结矩阵对响应状态码与响应头执行预检（清洗前调用）。
pub fn check_response_supported(status: u16, headers: &[(String, String)]) -> ClusterResult<()> {
    SupportMatrix::v1_frozen().check_response(status, headers)
}

/// 使用默认 v1 冻结矩阵对原始字节响应头执行预检（清洗前调用）。
pub fn check_raw_response_bytes_supported<'a, I>(status: u16, headers: I) -> ClusterResult<()>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    SupportMatrix::v1_frozen().check_raw_response(status, headers)
}

fn contains_event_stream(val_bytes: &[u8]) -> bool {
    let lossy = String::from_utf8_lossy(val_bytes);
    lossy.split(',').any(|part| {
        let media = part.split(';').next().unwrap_or("").trim();
        media.eq_ignore_ascii_case("text/event-stream")
    })
}

fn contains_trailers_token(val_bytes: &[u8]) -> bool {
    let lossy = String::from_utf8_lossy(val_bytes);
    lossy
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("trailers"))
}

#[cfg(test)]
mod tests {
    use http::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn enforces_v1_support_matrix_on_raw_requests_and_responses() {
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert("accept", HeaderValue::from_static("application/json"));
        assert!(check_request_supported(&Method::GET, &ok_headers).is_ok());

        let mut ws_headers = HeaderMap::new();
        ws_headers.insert("upgrade", HeaderValue::from_static("websocket"));
        ws_headers.insert("connection", HeaderValue::from_static("Upgrade"));
        assert!(matches!(
            check_request_supported(&Method::GET, &ws_headers),
            Err(ClusterError::UnsupportedProtocol {
                kind: "websocket",
                status: 501,
                ..
            })
        ));

        assert!(matches!(
            SupportMatrix::v1_frozen()
                .with_upgrade_status(426)
                .check_request(&Method::GET, &ws_headers),
            Err(ClusterError::UnsupportedProtocol {
                kind: "websocket",
                status: 426,
                ..
            })
        ));

        let mut conn_upgrade = HeaderMap::new();
        conn_upgrade.insert(
            HeaderName::from_static("connection"),
            HeaderValue::from_bytes(b"keep-alive, \xfe, Upgrade").unwrap(),
        );
        assert!(matches!(
            check_request_supported(&Method::GET, &conn_upgrade),
            Err(ClusterError::UnsupportedProtocol {
                kind: "upgrade",
                ..
            })
        ));

        assert!(matches!(
            check_raw_response_bytes_supported(
                200,
                [
                    ("Connection", &b"\xff, Upgrade"[..]),
                    ("Content-Type", &b"text/plain"[..]),
                ]
            ),
            Err(ClusterError::UnsupportedProtocol {
                kind: "upgrade",
                ..
            })
        ));

        assert!(matches!(
            check_raw_response_bytes_supported(200, [("Trailer", &b"x-digest"[..])]),
            Err(ClusterError::UnsupportedProtocol {
                kind: "http_trailers",
                status: 501,
                ..
            })
        ));

        assert!(matches!(
            SupportMatrix::v1_frozen().reject_trailers(),
            Err(ClusterError::UnsupportedProtocol {
                kind: "http_trailers",
                status: 501,
                ..
            })
        ));
    }
}
