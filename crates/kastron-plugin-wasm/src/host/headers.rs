use std::collections::HashSet;

use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};

use crate::error::{WasmError, WasmResult};

/// 严禁透传给 WASM 插件的敏感请求头与逐跳头（小写匹配）。
///
/// 与 Kastron M4 保持统一安全边界：杜绝将宿主原始认证凭据、Cookie 与传输逐跳头暴露给插件。
pub const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
    "set-cookie",
    "host",
    "connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "keep-alive",
    "proxy-connection",
    "trailer",
];

/// 严禁从 WASM 插件透传回下游 HTTP 客户端的逐跳头与响应走私敏感头（小写匹配）。
///
/// 强制剥离 `content-length` 以交由 HTTP 出口按实际 Body 长度重算，防止响应走私或截断。
pub const FORBIDDEN_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
    "content-length",
];

/// 严禁双向透传的 Kastron 内部框架头前缀（小写匹配）。
pub const FORBIDDEN_HEADER_PREFIX: &str = "x-kastron-";

pub fn is_forbidden_request_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(FORBIDDEN_HEADER_PREFIX)
        || FORBIDDEN_REQUEST_HEADERS.contains(&lower.as_str())
}

pub fn is_forbidden_response_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(FORBIDDEN_HEADER_PREFIX)
        || FORBIDDEN_RESPONSE_HEADERS.contains(&lower.as_str())
}

/// 校验并清洗传入 WASM 插件的请求头。
///
/// - 首先强制执行入站头数量与总字节预算（超限返 `413` 对应的 `RequestLimitExceeded`）；
/// - 解析 `Connection` 收集全部动态逐跳头并连同静态敏感头、`x-kastron-*` 与非法头一并剥离。
pub fn sanitize_inbound_headers(
    headers: &[(String, String)],
    max_headers: usize,
    max_header_bytes: usize,
) -> WasmResult<Vec<(String, String)>> {
    validate_header_budget(headers, max_headers, max_header_bytes, true)?;
    let dynamic_hop = collect_connection_tokens(headers);

    let mut sanitized = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let trimmed_name = name.trim();
        let lower = trimmed_name.to_ascii_lowercase();
        if is_forbidden_request_header(&lower) || dynamic_hop.contains(&lower) {
            continue;
        }
        if HeaderName::from_bytes(trimmed_name.as_bytes()).is_err()
            || HeaderValue::from_str(value).is_err()
        {
            continue;
        }
        sanitized.push((lower, value.clone()));
    }
    Ok(sanitized)
}

/// 校验并清洗 WASM 插件返回的响应头。
///
/// - 强制执行响应头数量与总字节预算（超限返 `502` 对应的 `ResponseLimitExceeded`）；
/// - 剥离静态/动态逐跳头、`content-length`、`trailer`、`x-kastron-*` 与默认 `set-cookie`。
pub fn sanitize_outbound_headers(
    headers: &[(String, String)],
    allow_set_cookie: bool,
    max_headers: usize,
    max_header_bytes: usize,
) -> WasmResult<HeaderMap> {
    validate_header_budget(headers, max_headers, max_header_bytes, false)?;
    let dynamic_hop = collect_connection_tokens(headers);

    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let trimmed_name = name.trim();
        let lower = trimmed_name.to_ascii_lowercase();
        if is_forbidden_response_header(&lower) || dynamic_hop.contains(&lower) {
            continue;
        }
        if !allow_set_cookie && lower == "set-cookie" {
            continue;
        }
        let Ok(header_name) = HeaderName::from_bytes(trimmed_name.as_bytes()) else {
            continue;
        };
        let Ok(header_value) = HeaderValue::from_str(value) else {
            continue;
        };
        map.append(header_name, header_value);
    }
    Ok(map)
}

/// 清洗插件发起宿主出站 HTTP 调用时的请求头，剔除逐跳头、主机覆盖头与非法字符。
pub fn sanitize_host_http_headers(
    headers: &[(String, String)],
    max_headers: usize,
    max_header_bytes: usize,
) -> Result<Vec<(String, String)>, &'static str> {
    if headers.len() > max_headers {
        return Err("host http header count exceeded");
    }
    let total_bytes: usize = headers
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .fold(0usize, usize::saturating_add);
    if total_bytes > max_header_bytes {
        return Err("host http header bytes exceeded");
    }

    let dynamic_hop = collect_connection_tokens(headers);
    let mut sanitized = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let trimmed = name.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with(FORBIDDEN_HEADER_PREFIX)
            || lower == "host"
            || FORBIDDEN_RESPONSE_HEADERS.contains(&lower.as_str())
            || dynamic_hop.contains(&lower)
        {
            continue;
        }
        if HeaderName::from_bytes(trimmed.as_bytes()).is_err()
            || HeaderValue::from_str(value).is_err()
        {
            return Err("invalid host http header name or value");
        }
        sanitized.push((lower, value.clone()));
    }
    Ok(sanitized)
}

/// 校验插件返回的最终 HTTP 响应状态码（严格限制 `200..=599`，排除 `1xx` 与 `600..=999`）。
pub fn validate_response_status(status: u16) -> WasmResult<StatusCode> {
    if !(200..=599).contains(&status) {
        return Err(WasmError::ResponseLimitExceeded {
            kind: "status_code",
            size: usize::from(status),
            max: 599,
        });
    }
    StatusCode::from_u16(status).map_err(|_| WasmError::ResponseLimitExceeded {
        kind: "status_code",
        size: usize::from(status),
        max: 599,
    })
}

fn validate_header_budget(
    headers: &[(String, String)],
    max_headers: usize,
    max_header_bytes: usize,
    inbound: bool,
) -> WasmResult<()> {
    if headers.len() > max_headers {
        return Err(if inbound {
            WasmError::RequestLimitExceeded {
                kind: "headers",
                size: headers.len(),
                max: max_headers,
            }
        } else {
            WasmError::ResponseLimitExceeded {
                kind: "headers",
                size: headers.len(),
                max: max_headers,
            }
        });
    }

    let mut total_bytes = 0usize;
    for (name, value) in headers {
        total_bytes = total_bytes
            .saturating_add(name.len())
            .saturating_add(value.len());
        if total_bytes > max_header_bytes {
            return Err(if inbound {
                WasmError::RequestLimitExceeded {
                    kind: "header_bytes",
                    size: total_bytes,
                    max: max_header_bytes,
                }
            } else {
                WasmError::ResponseLimitExceeded {
                    kind: "header_bytes",
                    size: total_bytes,
                    max: max_header_bytes,
                }
            });
        }
    }
    Ok(())
}

fn collect_connection_tokens(headers: &[(String, String)]) -> HashSet<String> {
    let mut dynamic_hop = HashSet::new();
    for (name, value) in headers {
        if name.trim().eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let lowered = token.trim().to_ascii_lowercase();
                if !lowered.is_empty() {
                    dynamic_hop.insert(lowered);
                }
            }
        }
    }
    dynamic_hop
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_strips_credentials_kastron_and_dynamic_hop_headers() {
        let headers = vec![
            ("Authorization".to_string(), "Bearer secret".to_string()),
            ("Cookie".to_string(), "sid=abc".to_string()),
            ("X-Api-Key".to_string(), "k_live_123".to_string()),
            ("Proxy-Authorization".to_string(), "Basic xxx".to_string()),
            ("X-Kastron-Caller".to_string(), "forged".to_string()),
            (
                "Connection".to_string(),
                "X-Custom-Hop, keep-alive".to_string(),
            ),
            ("X-Custom-Hop".to_string(), "drop-me".to_string()),
            ("Trailer".to_string(), "Expires".to_string()),
            ("X-Trace-Id".to_string(), "trace-42".to_string()),
        ];

        let sanitized = sanitize_inbound_headers(&headers, 64, 16 * 1024).expect("sanitized");
        assert_eq!(
            sanitized,
            vec![("x-trace-id".to_string(), "trace-42".to_string())]
        );
    }

    #[test]
    fn outbound_strips_smuggling_headers_and_rejects_1xx() {
        let headers = vec![
            ("Content-Length".to_string(), "9999".to_string()),
            ("Transfer-Encoding".to_string(), "chunked".to_string()),
            ("Trailer".to_string(), "X-Checksum".to_string()),
            ("X-Kastron-Internal".to_string(), "forged".to_string()),
            ("Connection".to_string(), "X-Hop-Resp".to_string()),
            ("X-Hop-Resp".to_string(), "drop".to_string()),
            ("Set-Cookie".to_string(), "sid=hijack".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];

        let denied = sanitize_outbound_headers(&headers, false, 64, 16 * 1024).expect("filtered");
        assert_eq!(denied.len(), 1);
        assert_eq!(denied.get("content-type").unwrap(), "application/json");
        assert!(denied.get("set-cookie").is_none());

        let allowed = sanitize_outbound_headers(&headers, true, 64, 16 * 1024).expect("filtered");
        assert_eq!(allowed.get("set-cookie").unwrap(), "sid=hijack");

        assert!(validate_response_status(100).is_err());
        assert!(validate_response_status(101).is_err());
        assert_eq!(
            validate_response_status(200).expect("200 valid"),
            StatusCode::OK
        );
    }
}
