use http::HeaderMap;

use crate::config::ClusterProtocolLimits;
use crate::error::{ClusterError, ClusterResult};

/// RFC 9110 静态逐跳头（小写匹配），严禁跨越主子机隧道透传。
pub const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// 请求方向默认强制剥离的敏感认证与上游伪造身份头（小写匹配）。
///
/// 除非网关通过 [`RequestHeaderPolicy`] 显式白名单授权，否则严禁将入口原始凭据透传给 Worker。
pub const SENSITIVE_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-forwarded-user",
    "x-auth-user",
    "x-remote-user",
];

/// 响应方向始终强制剥离的协议帧/长度头（小写匹配），防止上游伪造 `Content-Length` 引发走私或截断。
pub const FORBIDDEN_RESPONSE_HEADERS: &[&str] = &["content-length", "transfer-encoding", "trailer"];

/// Kastron 内部保留头前缀（小写匹配），严禁经由跨节点业务隧道透传或伪造。
pub const FORBIDDEN_HEADER_PREFIX: &str = "x-kastron-";

/// 请求方向头清洗策略。
///
/// 默认空列表即严格剥离全部 [`SENSITIVE_REQUEST_HEADERS`]；即便显式加入白名单，
/// 静态/动态逐跳头、`trailer` 与 `x-kastron-*` 仍被永久硬禁不可放行。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestHeaderPolicy {
    pub allowed_sensitive_headers: Vec<String>,
    pub allow_all_sensitive: bool,
}

impl RequestHeaderPolicy {
    pub fn strict() -> Self {
        Self::default()
    }

    /// 仅限已通过 Master mTLS 信任的 Worker 业务流解码端使用：
    /// 保留 Master 路由白名单显式放行的敏感头，同时仍永久强剥离静/动态逐跳头、`trailer` 与 `x-kastron-*`。
    pub fn allow_all_sensitive() -> Self {
        Self {
            allowed_sensitive_headers: Vec::new(),
            allow_all_sensitive: true,
        }
    }

    pub fn with_allowed_sensitive_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_sensitive_headers = headers
            .into_iter()
            .map(|h| h.into().trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty() && !is_forbidden_tunnel_header(h))
            .collect();
        self
    }

    fn is_sensitive_allowed(&self, lower_name: &str) -> bool {
        self.allow_all_sensitive
            || self
                .allowed_sensitive_headers
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(lower_name))
    }
}

/// 响应方向头清洗策略。
///
/// 默认关闭 `allow_response_set_cookie`（防止低信任 Worker 随意覆写主站会话 Cookie），
/// 仅当业务路由显式授权时保留合法多值 `set-cookie` 响应头。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResponseHeaderPolicy {
    pub allow_response_set_cookie: bool,
}

impl ResponseHeaderPolicy {
    pub const fn strict() -> Self {
        Self {
            allow_response_set_cookie: false,
        }
    }

    pub const fn with_allow_set_cookie(mut self, allow: bool) -> Self {
        self.allow_response_set_cookie = allow;
        self
    }
}

/// 编解码层可传入的双方向头策略聚合。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TunnelHeaderPolicies {
    pub request: RequestHeaderPolicy,
    pub response: ResponseHeaderPolicy,
}

/// 判断头名称是否属于静态逐跳头。
pub fn is_hop_by_hop_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    HOP_BY_HOP_HEADERS.contains(&lower.as_str())
}

/// 判断头名称是否属于隧道双方向永久禁止的头（静态逐跳头或 `x-kastron-*`）。
pub fn is_forbidden_tunnel_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with(FORBIDDEN_HEADER_PREFIX) || HOP_BY_HOP_HEADERS.contains(&lower.as_str())
}

/// 判断头名称是否属于请求方向默认剥离的敏感凭据/伪造身份头。
pub fn is_sensitive_request_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_REQUEST_HEADERS.contains(&lower.as_str())
}

/// 判断头名称在给定授权策略下是否属于响应方向禁止透传头。
pub fn is_forbidden_response_header(name: &str, allow_set_cookie: bool) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if is_forbidden_tunnel_header(&lower) || FORBIDDEN_RESPONSE_HEADERS.contains(&lower.as_str()) {
        return true;
    }
    !allow_set_cookie && lower == "set-cookie"
}

/// 使用 lossy UTF-8 解析所有 `Connection` 头中逗号分隔的动态逐跳头声明列表。
///
/// 采用 `from_utf8_lossy` 防止攻击者在 `Connection` 头值中掺入非 UTF-8 `obs-text` 字节，
/// 导致仅做严格 `to_str()` 解析的代理跳过该条 `Connection` 头而放行动态逐跳头走私。
pub fn extract_connection_tokens_raw<'a, I>(headers: I) -> Vec<String>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let mut dynamic = Vec::new();
    for (name, raw_val) in headers {
        if !name.eq_ignore_ascii_case("connection") {
            continue;
        }
        let lossy = String::from_utf8_lossy(raw_val);
        for token in lossy.split(',') {
            let trimmed = token.trim().to_ascii_lowercase();
            if !trimmed.is_empty() && !dynamic.iter().any(|existing| existing == &trimmed) {
                dynamic.push(trimmed);
            }
        }
    }
    dynamic
}

/// 请求方向原始头清洗（RFC 9110 多值头保留 + 敏感凭据默认强剥离）。
///
/// - 强剥离 `authorization`、`proxy-authorization`、`cookie`、`x-api-key`、`x-forwarded-user`、
///   `x-auth-user`、`x-remote-user`（除非在 [`RequestHeaderPolicy`] 中显式白名单授权）；
/// - 永久剥离 `x-kastron-*`、全部静态逐跳头（含 `trailer`）与 `Connection`（lossy UTF-8）动态逐跳头；
/// - 丢弃含非 UTF-8 或控制字符的非法头名/头值，保留全部合法多值头顺序。
pub fn sanitize_request_headers_from_raw<'a, I>(
    headers: I,
    policy: &RequestHeaderPolicy,
) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let raw: Vec<(&'a str, &'a [u8])> = headers.into_iter().collect();
    let dynamic_hop = extract_connection_tokens_raw(raw.iter().copied());

    let mut out = Vec::with_capacity(raw.len());
    for (name, val_bytes) in raw {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty()
            || !lower.bytes().all(is_http_token_byte)
            || is_forbidden_tunnel_header(&lower)
            || dynamic_hop.iter().any(|h| h == &lower)
        {
            continue;
        }
        if is_sensitive_request_header(&lower) && !policy.is_sensitive_allowed(&lower) {
            continue;
        }
        let Ok(val_str) = std::str::from_utf8(val_bytes) else {
            continue;
        };
        if !val_str.bytes().all(is_valid_header_value_byte) {
            continue;
        }
        out.push((lower, val_str.to_string()));
    }
    out
}

/// 请求方向 `HeaderMap` 清洗。
pub fn sanitize_request_header_map(
    headers: &HeaderMap,
    policy: &RequestHeaderPolicy,
) -> Vec<(String, String)> {
    sanitize_request_headers_from_raw(
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
        policy,
    )
}

/// 请求方向 `(String, String)` 头列表清洗。
pub fn sanitize_request_headers(
    headers: &[(String, String)],
    policy: &RequestHeaderPolicy,
) -> Vec<(String, String)> {
    sanitize_request_headers_from_raw(
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
        policy,
    )
}

/// 响应方向原始头清洗（剔除 `content-length`/`transfer-encoding`/`trailer`/`x-kastron-*`/动态逐跳头）。
///
/// - 始终剥离 `content-length`，确保网关统一按实际体与 `HEAD`/`204`/`304` 生成安全长度；
/// - 保留合法多值响应头（如 `x-multi`、`cache-control`）；
/// - 仅当 `policy.allow_response_set_cookie == true` 时保留多值 `set-cookie`。
pub fn sanitize_response_headers_from_raw<'a, I>(
    headers: I,
    policy: &ResponseHeaderPolicy,
) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let raw: Vec<(&'a str, &'a [u8])> = headers.into_iter().collect();
    let dynamic_hop = extract_connection_tokens_raw(raw.iter().copied());

    let mut out = Vec::with_capacity(raw.len());
    for (name, val_bytes) in raw {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty()
            || !lower.bytes().all(is_http_token_byte)
            || is_forbidden_response_header(&lower, policy.allow_response_set_cookie)
            || dynamic_hop.iter().any(|h| h == &lower)
        {
            continue;
        }
        let Ok(val_str) = std::str::from_utf8(val_bytes) else {
            continue;
        };
        if !val_str.bytes().all(is_valid_header_value_byte) {
            continue;
        }
        out.push((lower, val_str.to_string()));
    }
    out
}

/// 响应方向 `HeaderMap` 清洗。
pub fn sanitize_response_header_map(
    headers: &HeaderMap,
    policy: &ResponseHeaderPolicy,
) -> Vec<(String, String)> {
    sanitize_response_headers_from_raw(
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
        policy,
    )
}

/// 响应方向 `(String, String)` 头列表清洗。
pub fn sanitize_response_headers(
    headers: &[(String, String)],
    policy: &ResponseHeaderPolicy,
) -> Vec<(String, String)> {
    sanitize_response_headers_from_raw(
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes())),
        policy,
    )
}

/// 默认安全清洗入口（按最严格请求方向策略执行，剥离敏感凭据、逐跳头与 `x-kastron-*`）。
///
/// 新代码请按方向显式调用 [`sanitize_request_headers_from_raw`] 或 [`sanitize_response_headers_from_raw`]。
pub fn sanitize_tunnel_headers_from_raw<'a, I>(headers: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    sanitize_request_headers_from_raw(headers, &RequestHeaderPolicy::strict())
}

/// 默认安全 `HeaderMap` 清洗入口（按请求方向默认策略强剥离敏感凭据）。
pub fn sanitize_http_header_map(headers: &HeaderMap) -> Vec<(String, String)> {
    sanitize_request_header_map(headers, &RequestHeaderPolicy::strict())
}

/// 默认安全 `(String, String)` 清洗入口（按请求方向默认策略强剥离敏感凭据）。
pub fn sanitize_tunnel_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    sanitize_request_headers(headers, &RequestHeaderPolicy::strict())
}

/// 校验头数量、总字节预算及 RFC 9110 token/field-value 字符合法性（防 CRLF/NUL 注入）。
pub fn validate_headers_budget(
    headers: &[(String, String)],
    limits: &ClusterProtocolLimits,
) -> ClusterResult<()> {
    if headers.len() > limits.max_headers {
        return Err(ClusterError::TooManyHeaders {
            count: headers.len(),
            max: limits.max_headers,
        });
    }
    let mut total_bytes = 0usize;
    for (name, value) in headers {
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(ClusterError::ProtocolViolation(
                "header name contains forbidden or control characters".to_string(),
            ));
        }
        if !value.bytes().all(is_valid_header_value_byte) {
            return Err(ClusterError::ProtocolViolation(
                "header value contains forbidden control characters".to_string(),
            ));
        }
        let pair_len = name.len().saturating_add(value.len());
        if pair_len > limits.max_header_bytes {
            return Err(ClusterError::HeadersTooLarge {
                size: pair_len,
                max: limits.max_header_bytes,
            });
        }
        total_bytes = total_bytes.saturating_add(pair_len);
        if total_bytes > limits.max_header_bytes {
            return Err(ClusterError::HeadersTooLarge {
                size: total_bytes,
                max: limits.max_header_bytes,
            });
        }
    }
    Ok(())
}

pub(crate) fn is_http_token_byte(b: u8) -> bool {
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

pub(crate) fn is_valid_header_value_byte(b: u8) -> bool {
    // 遵循 RFC 9110 field-value 可见 ASCII 与 HTAB/SP，严禁 CR/LF/NUL 与控制字符防头注入。
    b == b'\t' || (0x20..=0x7e).contains(&b)
}

#[cfg(test)]
mod tests {
    use http::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn request_sanitization_strips_sensitive_credentials_and_supports_explicit_whitelist() {
        let mut map = HeaderMap::new();
        map.append("authorization", HeaderValue::from_static("Bearer secret"));
        map.append("proxy-authorization", HeaderValue::from_static("Basic abc"));
        map.append("cookie", HeaderValue::from_static("sid=123"));
        map.append("x-api-key", HeaderValue::from_static("k_secret"));
        map.append("x-forwarded-user", HeaderValue::from_static("admin"));
        map.append("x-auth-user", HeaderValue::from_static("root"));
        map.append("x-remote-user", HeaderValue::from_static("ops"));
        map.append("x-kastron-caller", HeaderValue::from_static("forged"));
        map.append("trailer", HeaderValue::from_static("x-checksum"));
        map.append(
            HeaderName::from_static("connection"),
            HeaderValue::from_bytes(b"keep-alive, x-secret-hop, \xfe-bad").unwrap(),
        );
        map.append("x-secret-hop", HeaderValue::from_static("drop-me"));
        map.append("x-custom", HeaderValue::from_static("v1"));
        map.append("x-custom", HeaderValue::from_static("v2"));

        let strict = sanitize_request_header_map(&map, &RequestHeaderPolicy::strict());
        assert_eq!(
            strict,
            vec![
                ("x-custom".to_string(), "v1".to_string()),
                ("x-custom".to_string(), "v2".to_string()),
            ]
        );

        // 显式白名单可放行指定敏感头，但仍不可放行 x-kastron-* / 逐跳头
        let allow_policy = RequestHeaderPolicy::strict().with_allowed_sensitive_headers([
            "authorization",
            "x-kastron-caller",
            "trailer",
        ]);
        let allowed = sanitize_request_header_map(&map, &allow_policy);
        assert_eq!(
            allowed,
            vec![
                ("authorization".to_string(), "Bearer secret".to_string()),
                ("x-custom".to_string(), "v1".to_string()),
                ("x-custom".to_string(), "v2".to_string()),
            ]
        );
    }

    #[test]
    fn response_sanitization_strips_content_length_and_gates_set_cookie() {
        let mut map = HeaderMap::new();
        map.append("content-length", HeaderValue::from_static("99999"));
        map.append("transfer-encoding", HeaderValue::from_static("chunked"));
        map.append("trailer", HeaderValue::from_static("x-sig"));
        map.append("x-kastron-internal", HeaderValue::from_static("1"));
        map.append("set-cookie", HeaderValue::from_static("a=1; Path=/"));
        map.append("set-cookie", HeaderValue::from_static("b=2; HttpOnly"));
        map.append("x-multi", HeaderValue::from_static("one"));
        map.append("x-multi", HeaderValue::from_static("two"));
        map.append(
            HeaderName::from_static("connection"),
            HeaderValue::from_bytes(b"\xff, x-hop-resp").unwrap(),
        );
        map.append("x-hop-resp", HeaderValue::from_static("strip"));

        let strict = sanitize_response_header_map(&map, &ResponseHeaderPolicy::strict());
        assert_eq!(
            strict,
            vec![
                ("x-multi".to_string(), "one".to_string()),
                ("x-multi".to_string(), "two".to_string()),
            ]
        );

        let with_cookies = sanitize_response_header_map(
            &map,
            &ResponseHeaderPolicy::strict().with_allow_set_cookie(true),
        );
        assert_eq!(
            with_cookies,
            vec![
                ("set-cookie".to_string(), "a=1; Path=/".to_string()),
                ("set-cookie".to_string(), "b=2; HttpOnly".to_string()),
                ("x-multi".to_string(), "one".to_string()),
                ("x-multi".to_string(), "two".to_string()),
            ]
        );
    }
}
