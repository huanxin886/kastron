use std::net::Ipv6Addr;

use bytes::Bytes;
use http::header::{CONNECTION, HOST, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Uri, Version};

use crate::core::types::RawRequestTarget;

/// 默认清除的非信任外部转发身份与来源地址请求头集合（精确匹配）。
const UNTRUSTED_IDENTITY_HEADERS: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-groups",
    "x-forwarded-preferred-username",
    "x-forwarded-access-token",
    "x-forwarded-client-cert",
    "x-forwarded-host",
    "x-real-ip",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "x-envoy-external-address",
    "x-client-cert",
    "x-client-verify",
    "x-client-dn",
    "x-auth-user",
    "x-remote-user",
    "x-remote-group",
    "x-authenticated-userid",
    "x-authenticated-user",
    "x-amzn-remapped-authorization",
    "x-goog-authenticated-user-email",
    "x-goog-authenticated-user-id",
    "x-goog-iap-jwt-assertion",
    "x-ms-client-principal",
    "x-ms-client-principal-id",
    "x-ms-client-principal-name",
];

/// 默认清除的非信任外部身份与内部保留命名空间前缀（前缀匹配）。
const UNTRUSTED_HEADER_PREFIXES: &[&str] = &[
    "x-kastron-",
    "x-ssl-client-",
    "x-amzn-oidc-",
    "cf-access-",
    "x-auth-request-",
];

#[inline]
pub(crate) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
pub(crate) fn is_rfc3986_unreserved_or_subdelim(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
    )
}

#[inline]
pub(crate) fn is_rfc3986_pchar_unencoded(b: u8) -> bool {
    is_rfc3986_unreserved_or_subdelim(b) || b == b':' || b == b'@'
}

pub(crate) fn is_ambiguous_dot_segment(segment: &str) -> bool {
    segment == "."
        || segment == ".."
        || segment.eq_ignore_ascii_case("%2e")
        || segment.eq_ignore_ascii_case(".%2e")
        || segment.eq_ignore_ascii_case("%2e.")
        || segment.eq_ignore_ascii_case("%2e%2e")
}

/// 按 RFC 3986 字符集与确定性安全规则校验原始 origin-form 请求目标（保留合法 query 原始顺序与字节）。
pub fn validate_request_target(target: &RawRequestTarget) -> Result<(), &'static str> {
    let raw_bytes = target.as_bytes();
    if raw_bytes.is_empty() || raw_bytes[0] != b'/' {
        return Err("request target must be an origin-form path starting with '/'");
    }

    for &b in raw_bytes {
        if b <= 0x20 || b >= 0x7F {
            return Err("request target contains control, whitespace, or non-ASCII characters");
        }
        if b == b'#' {
            return Err("request target must not contain URI fragment '#'");
        }
    }

    let path_bytes = target.raw_path_bytes();
    let Ok(path) = std::str::from_utf8(path_bytes) else {
        return Err("request path is not valid ASCII");
    };
    if path.contains('\\') {
        return Err("request path must not contain backslashes");
    }
    if path.contains("//") {
        return Err("request path must not contain duplicate slashes");
    }

    validate_rfc3986_path(path_bytes)?;

    if let Some(query_bytes) = target.raw_query_bytes() {
        validate_rfc3986_query(query_bytes)?;
    }

    for segment in path[1..].split('/') {
        if is_ambiguous_dot_segment(segment) {
            return Err("request path must not contain dot segments");
        }
    }

    Ok(())
}

fn validate_rfc3986_path(bytes: &[u8]) -> Result<(), &'static str> {
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' => i += 1,
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("malformed percent-encoding in request path");
                }
                let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                    return Err("malformed percent-encoding in request path");
                };
                let decoded = (hi << 4) | lo;
                if decoded == 0x00 {
                    return Err("request path must not contain encoded null byte %00");
                }
                if decoded == b'/' {
                    return Err("request path must not contain encoded slash %2F");
                }
                if decoded == b'\\' {
                    return Err("request path must not contain encoded backslash %5C");
                }
                if decoded < 0x20 || decoded == 0x7F {
                    return Err("request path must not contain encoded control characters");
                }
                i += 3;
            }
            b if is_rfc3986_pchar_unencoded(b) => i += 1,
            _ => return Err("request path contains invalid RFC 3986 character"),
        }
    }
    Ok(())
}

fn validate_rfc3986_query(bytes: &[u8]) -> Result<(), &'static str> {
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'/' | b'?' => i += 1,
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("malformed percent-encoding in request query");
                }
                let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                    return Err("malformed percent-encoding in request query");
                };
                let decoded = (hi << 4) | lo;
                if decoded == 0x00 {
                    return Err("request query must not contain null byte %00");
                }
                i += 3;
            }
            b if is_rfc3986_pchar_unencoded(b) => i += 1,
            _ => return Err("request query contains invalid RFC 3986 character"),
        }
    }
    Ok(())
}

/// 校验 `Host` / URI `authority` 语法（含标准 IPv6 地址语法校验、禁止 userinfo `@`、空白、非法端口）。
fn validate_and_canonicalize_authority(raw: &[u8]) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Err("authority / Host must not be empty");
    }
    if raw.iter().any(|&b| b <= 0x20 || b >= 0x7F) {
        return Err("authority / Host contains invalid ASCII or whitespace");
    }
    if raw
        .iter()
        .any(|&b| matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        return Err("authority / Host must not contain userinfo '@' or URI delimiters");
    }

    let raw_str = std::str::from_utf8(raw).map_err(|_| "authority / Host is not valid ASCII")?;

    let (host_part, port_part) = if raw_str.starts_with('[') {
        let Some(close_bracket) = raw_str.find(']') else {
            return Err("unclosed IPv6 literal in Host / authority");
        };
        let ipv6_inner = &raw_str[1..close_bracket];
        if ipv6_inner.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 address literal in Host / authority");
        }
        let rest = &raw_str[close_bracket + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(':') {
            Some(p)
        } else {
            return Err("invalid characters after IPv6 literal in Host / authority");
        };
        (&raw_str[..=close_bracket], port)
    } else {
        match raw_str.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return Err("unbracketed multiple colons in Host / authority");
                }
                (h, Some(p))
            }
            None => (raw_str, None),
        }
    };

    if host_part.is_empty() {
        return Err("empty host in Host / authority");
    }

    if !host_part.starts_with('[') {
        let hb = host_part.as_bytes();
        let mut i = 0usize;
        while i < hb.len() {
            if hb[i] == b'%' {
                if i + 2 >= hb.len() {
                    return Err("malformed percent-encoding in Host / authority");
                }
                let (Some(hi), Some(lo)) = (hex_val(hb[i + 1]), hex_val(hb[i + 2])) else {
                    return Err("malformed percent-encoding in Host / authority");
                };
                let decoded = (hi << 4) | lo;
                if decoded <= 0x20
                    || decoded >= 0x7F
                    || matches!(decoded, b'/' | b'?' | b'#' | b'\\' | b'@' | b':')
                {
                    return Err("encoded delimiter or control byte in Host / authority");
                }
                i += 3;
            } else if is_rfc3986_unreserved_or_subdelim(hb[i]) {
                i += 1;
            } else {
                return Err("invalid character in Host / authority");
            }
        }
    }

    if let Some(port) = port_part {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid port in Host / authority");
        }
        if port.parse::<u16>().is_err() {
            return Err("port out of u16 range in Host / authority");
        }
        Ok(format!("{}:{port}", host_part.to_ascii_lowercase()))
    } else {
        Ok(host_part.to_ascii_lowercase())
    }
}

/// 解析原始请求目标（支持 origin-form 与 http/https absolute-form）并与 `Host` 头做唯一性校验。
pub(crate) fn validate_inbound_target_and_host<B>(
    req: &mut Request<B>,
    wire_target: Option<Bytes>,
) -> Result<RawRequestTarget, &'static str> {
    let raw_bytes = match wire_target {
        Some(bytes) => bytes,
        None => Bytes::copy_from_slice(req.uri().to_string().as_bytes()),
    };

    if raw_bytes.is_empty() {
        return Err("empty request target");
    }
    for &b in raw_bytes.as_ref() {
        if b <= 0x20 || b >= 0x7F {
            return Err("request target contains control, whitespace, or non-ASCII characters");
        }
        if b == b'#' {
            return Err("request target must not contain URI fragment '#'");
        }
    }

    let (origin_target, uri_authority_canonical) = if raw_bytes[0] == b'/' {
        (RawRequestTarget::from_raw_bytes(raw_bytes), None)
    } else if let Some(scheme_sep) = raw_bytes.windows(3).position(|w| w == b"://") {
        let scheme = &raw_bytes[..scheme_sep];
        if !scheme.eq_ignore_ascii_case(b"http") && !scheme.eq_ignore_ascii_case(b"https") {
            return Err("unsupported URI scheme in absolute-form request target");
        }
        let after_scheme = &raw_bytes[scheme_sep + 3..];
        let split_pos = after_scheme
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(after_scheme.len());
        let auth_slice = &after_scheme[..split_pos];
        let canonical_auth = validate_and_canonicalize_authority(auth_slice)?;

        let tail = &after_scheme[split_pos..];
        let origin_bytes = if tail.is_empty() {
            Bytes::from_static(b"/")
        } else if tail[0] == b'?' {
            let mut prefixed = Vec::with_capacity(1 + tail.len());
            prefixed.push(b'/');
            prefixed.extend_from_slice(tail);
            Bytes::from(prefixed)
        } else {
            raw_bytes.slice(scheme_sep + 3 + split_pos..)
        };
        (
            RawRequestTarget::from_raw_bytes(origin_bytes),
            Some(canonical_auth),
        )
    } else {
        return Err(
            "request target must be origin-form starting with '/' or http(s) absolute-form",
        );
    };

    validate_request_target(&origin_target)?;

    let mut host_iter = req.headers().get_all(HOST).iter();
    let first_host = host_iter.next();
    if host_iter.next().is_some() {
        return Err("duplicate Host header");
    }

    let effective_authority = match (first_host, uri_authority_canonical, req.version()) {
        (Some(host_val), Some(uri_auth), _) => {
            let header_auth = validate_and_canonicalize_authority(host_val.as_bytes())?;
            if header_auth != uri_auth {
                return Err("Host header conflicts with absolute-form URI authority");
            }
            Some(uri_auth)
        }
        (Some(host_val), None, _) => {
            let header_auth = validate_and_canonicalize_authority(host_val.as_bytes())?;
            Some(header_auth)
        }
        (None, Some(_), Version::HTTP_11) | (None, None, Version::HTTP_11) => {
            return Err("missing required Host header in HTTP/1.1 request");
        }
        (None, Some(uri_auth), _) => Some(uri_auth),
        (None, None, _) => None,
    };

    if let Some(canonical_host) = effective_authority {
        if let Ok(hv) = HeaderValue::from_str(&canonical_host) {
            req.headers_mut().insert(HOST, hv);
        }
    }

    let clean_uri = Uri::try_from(origin_target.as_bytes())
        .map_err(|_| "failed to construct validated origin-form URI")?;
    *req.uri_mut() = clean_uri;

    Ok(origin_target)
}

/// 记录入站 `Connection` 头点名但被 Edge 为核心 HTTP/1.1 分帧语义保留的受保护头名集合。
///
/// Edge 不会提前移除 `host`、`content-length`、`transfer-encoding` 与 `content-type`，
/// 但在移除 `Connection` 头后会将此只读元数据注入 `Request::extensions()`，
/// 供下游代理或插件网关在协议/WIT 边界完整剥离这些被 `Connection` 点名的字段（RFC 9110 §7.6.1）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectionNominatedProtectedHeaders {
    host: bool,
    content_length: bool,
    transfer_encoding: bool,
    content_type: bool,
}

impl ConnectionNominatedProtectedHeaders {
    pub const fn is_empty(&self) -> bool {
        !(self.host || self.content_length || self.transfer_encoding || self.content_type)
    }

    pub fn contains(&self, name: &str) -> bool {
        let lower = name.trim();
        (self.host && lower.eq_ignore_ascii_case("host"))
            || (self.content_length && lower.eq_ignore_ascii_case("content-length"))
            || (self.transfer_encoding && lower.eq_ignore_ascii_case("transfer-encoding"))
            || (self.content_type && lower.eq_ignore_ascii_case("content-type"))
    }

    pub(crate) fn record(&mut self, token: &[u8]) {
        if token.eq_ignore_ascii_case(b"host") {
            self.host = true;
        } else if token.eq_ignore_ascii_case(b"content-length") {
            self.content_length = true;
        } else if token.eq_ignore_ascii_case(b"transfer-encoding") {
            self.transfer_encoding = true;
        } else if token.eq_ignore_ascii_case(b"content-type") {
            self.content_type = true;
        }
    }
}

/// 剥离所有 `x-kastron-*` 内部命名空间头、非信任代理身份头（精确 + 前缀）以及 `Connection` 声明的逐跳字段。
pub fn sanitize_request_headers(headers: &mut HeaderMap) {
    let _ = sanitize_request_headers_with_nominated(headers);
}

/// 执行入站头清洗，并返回被 `Connection` 点名但被 Edge 保留的受保护分帧头元数据。
pub(crate) fn sanitize_request_headers_with_nominated(
    headers: &mut HeaderMap,
) -> ConnectionNominatedProtectedHeaders {
    let has_upgrade_header = headers.contains_key(UPGRADE);
    let mut keep_upgrade_token = false;
    let mut hop_by_hop_targets: Vec<HeaderName> = Vec::new();
    let mut nominated = ConnectionNominatedProtectedHeaders::default();

    for conn_val in headers.get_all(CONNECTION) {
        for raw_token in conn_val.as_bytes().split(|&b| b == b',') {
            let token = raw_token.trim_ascii();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case(b"upgrade") && has_upgrade_header {
                keep_upgrade_token = true;
                continue;
            }
            if is_protected_framing_header(token) {
                nominated.record(token);
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(token) {
                hop_by_hop_targets.push(name);
            }
        }
    }

    headers.remove(CONNECTION);
    if keep_upgrade_token {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    }

    for target in hop_by_hop_targets {
        headers.remove(&target);
    }

    for &untrusted in UNTRUSTED_IDENTITY_HEADERS {
        headers.remove(untrusted);
    }

    let prefixed_to_strip: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let key = name.as_str();
            UNTRUSTED_HEADER_PREFIXES
                .iter()
                .any(|prefix| key.starts_with(prefix))
        })
        .cloned()
        .collect();
    for name in prefixed_to_strip {
        headers.remove(&name);
    }

    nominated
}

fn is_protected_framing_header(token: &[u8]) -> bool {
    token.eq_ignore_ascii_case(b"host")
        || token.eq_ignore_ascii_case(b"content-length")
        || token.eq_ignore_ascii_case(b"transfer-encoding")
        || token.eq_ignore_ascii_case(b"content-type")
}

fn is_rfc9110_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn trim_http_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn is_token68(s: &[u8]) -> bool {
    let trimmed_eq = match s.iter().rposition(|&b| b != b'=') {
        Some(idx) => &s[..=idx],
        None => return false,
    };
    !trimmed_eq.is_empty()
        && trimmed_eq.iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn consume_quoted_string(bytes: &[u8]) -> Option<&[u8]> {
    let rest = bytes.strip_prefix(b"\"")?;
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i] {
            b'"' => return Some(&rest[i + 1..]),
            b'\\' => {
                i += 1;
                if i >= rest.len() {
                    return None;
                }
                let esc = rest[i];
                if !(esc == b'\t' || esc == b' ' || (0x21..=0x7E).contains(&esc) || esc >= 0x80) {
                    return None;
                }
                i += 1;
            }
            b => {
                if !(b == b'\t'
                    || b == b' '
                    || b == 0x21
                    || (0x23..=0x5B).contains(&b)
                    || (0x5D..=0x7E).contains(&b)
                    || b >= 0x80)
                {
                    return None;
                }
                i += 1;
            }
        }
    }
    None
}

/// 按 RFC 9110 §11.6.1 / §11.1 校验 `WWW-Authenticate` 挑战头语法（覆盖 `auth-scheme`、`token68` 与 `auth-param` 列表）。
pub(crate) fn is_valid_www_authenticate_value(val: &HeaderValue) -> bool {
    let mut rest = trim_http_ows(val.as_bytes());
    if rest.is_empty() {
        return false;
    }
    if rest.iter().any(|&b| b < 0x20 && b != b'\t' || b == 0x7F) {
        return false;
    }

    let mut saw_challenge = false;
    while !rest.is_empty() {
        while let Some(stripped) = rest.strip_prefix(b",") {
            rest = trim_http_ows(stripped);
        }
        if rest.is_empty() {
            break;
        }

        let scheme_end = rest
            .iter()
            .position(|&b| !is_rfc9110_tchar(b))
            .unwrap_or(rest.len());
        if scheme_end == 0 {
            return false;
        }
        saw_challenge = true;
        rest = &rest[scheme_end..];

        if rest.is_empty() {
            break;
        }
        if rest.starts_with(b",") || trim_http_ows(rest).starts_with(b",") {
            rest = trim_http_ows(rest);
            continue;
        }
        if !rest.starts_with(b" ") {
            return false;
        }
        while let Some(s) = rest.strip_prefix(b" ") {
            rest = s;
        }
        if rest.is_empty() {
            return false;
        }

        // 先尝试判断是否为单个 `token68`（后面结束或以 `,` 引出下一个挑战）。
        let token68_end = rest
            .iter()
            .position(|&b| b == b',' || b == b' ' || b == b'\t')
            .unwrap_or(rest.len());
        let candidate = &rest[..token68_end];
        let after_candidate = trim_http_ows(&rest[token68_end..]);
        if is_token68(candidate)
            && (after_candidate.is_empty() || after_candidate.starts_with(b","))
        {
            rest = after_candidate;
            continue;
        }

        // 否则按 `auth-param *( OWS "," OWS auth-param )` 解析，同时支持 `,` 后切换到下一个 `auth-scheme`。
        // RFC 9110 §11.1：同一 challenge 内的 auth-param 参数名大小写不敏感不得重复出现。
        let mut seen_params: Vec<&[u8]> = Vec::new();
        loop {
            rest = trim_http_ows(rest);
            if rest.is_empty() {
                break;
            }
            let name_end = rest
                .iter()
                .position(|&b| !is_rfc9110_tchar(b))
                .unwrap_or(rest.len());
            if name_end == 0 {
                return false;
            }
            let param_name = &rest[..name_end];
            let after_name = trim_http_ows(&rest[name_end..]);
            let Some(after_eq) = after_name.strip_prefix(b"=") else {
                // 若已至少成功解析过一个 auth-param，此处遇到无 `=` 的合法 token 说明是逗号后的下一个挑战 scheme。
                if !seen_params.is_empty() {
                    break;
                }
                return false;
            };
            if seen_params
                .iter()
                .any(|prev| prev.eq_ignore_ascii_case(param_name))
            {
                return false;
            }
            seen_params.push(param_name);
            let val_start = trim_http_ows(after_eq);
            if val_start.is_empty() {
                return false;
            }
            rest = if val_start.starts_with(b"\"") {
                let Some(rem) = consume_quoted_string(val_start) else {
                    return false;
                };
                rem
            } else {
                let vend = val_start
                    .iter()
                    .position(|&b| !is_rfc9110_tchar(b))
                    .unwrap_or(val_start.len());
                if vend == 0 {
                    return false;
                }
                &val_start[vend..]
            };
            rest = trim_http_ows(rest);
            if let Some(after_comma) = rest.strip_prefix(b",") {
                rest = trim_http_ows(after_comma);
                if rest.is_empty() {
                    return false;
                }
            } else if rest.is_empty() {
                break;
            } else {
                return false;
            }
        }
    }

    saw_challenge
}
