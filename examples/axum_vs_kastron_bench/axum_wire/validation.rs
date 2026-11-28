//! 原生 Axum 等价对照端：RFC 3986 目标路径/Host 严格校验与代理敏感头清理。

use axum::http::header::{CONNECTION, HOST, UPGRADE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, Version};
use bytes::Bytes;

use super::AxumWireTargetState;

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_unreserved_or_subdelim(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
}

fn is_pchar_unencoded(b: u8) -> bool {
    is_unreserved_or_subdelim(b) || b == b':' || b == b'@'
}

fn validate_authority(raw: &[u8]) -> Result<String, &'static str> {
    if raw.is_empty()
        || raw
            .iter()
            .any(|&b| b <= 0x20 || b >= 0x7F || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        return Err("invalid host");
    }
    let s = std::str::from_utf8(raw).map_err(|_| "non-ascii host")?;
    let (host, port) = if s.starts_with('[') {
        let end = s.find(']').ok_or("unclosed ipv6")?;
        if s[1..end].parse::<std::net::Ipv6Addr>().is_err() {
            return Err("bad ipv6");
        }
        let rest = &s[end + 1..];
        let p = if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(':') {
            Some(p)
        } else {
            return Err("bad ipv6 suffix");
        };
        (&s[..=end], p)
    } else {
        match s.split_once(':') {
            Some((h, p)) if !p.contains(':') => (h, Some(p)),
            Some(_) => return Err("multiple colons"),
            None => (s, None),
        }
    };
    if host.is_empty() {
        return Err("empty host");
    }
    if !host.starts_with('[')
        && host
            .as_bytes()
            .iter()
            .any(|&b| !(is_unreserved_or_subdelim(b) || b == b'%'))
    {
        return Err("bad host char");
    }
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
            return Err("bad port");
        }
        Ok(format!("{}:{p}", host.to_ascii_lowercase()))
    } else {
        Ok(host.to_ascii_lowercase())
    }
}

pub fn validate_target_and_host<B>(
    req: &mut Request<B>,
    wire_target: AxumWireTargetState,
) -> Result<Option<u64>, (StatusCode, &'static str)> {
    let (raw, req_seq) = match wire_target {
        AxumWireTargetState::Captured {
            raw_target,
            req_seq,
        } => (raw_target, Some(req_seq)),
        AxumWireTargetState::Rejected { status, reason, .. } => return Err((status, reason)),
    };
    if raw.is_empty() || raw.iter().any(|&b| b <= 0x20 || b >= 0x7F || b == b'#') {
        return Err((StatusCode::BAD_REQUEST, "invalid target bytes"));
    }
    let (origin, uri_auth) = if raw[0] == b'/' {
        (raw, None)
    } else if let Some(sep) = raw.windows(3).position(|w| w == b"://") {
        let scheme = &raw[..sep];
        if !scheme.eq_ignore_ascii_case(b"http") && !scheme.eq_ignore_ascii_case(b"https") {
            return Err((StatusCode::BAD_REQUEST, "bad scheme"));
        }
        let rest = &raw[sep + 3..];
        let split = rest
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(rest.len());
        let auth = validate_authority(&rest[..split]).map_err(|r| (StatusCode::BAD_REQUEST, r))?;
        let tail = &rest[split..];
        let orig = if tail.is_empty() {
            Bytes::from_static(b"/")
        } else if tail[0] == b'?' {
            let mut v = Vec::with_capacity(1 + tail.len());
            v.push(b'/');
            v.extend_from_slice(tail);
            Bytes::from(v)
        } else {
            raw.slice(sep + 3 + split..)
        };
        (orig, Some(auth))
    } else {
        return Err((StatusCode::BAD_REQUEST, "invalid target form"));
    };

    let q_pos = origin.iter().position(|&b| b == b'?');
    let path_b = q_pos.map_or(origin.as_ref(), |i| &origin[..i]);
    let path_s = std::str::from_utf8(path_b).map_err(|_| (StatusCode::BAD_REQUEST, "bad path"))?;
    if path_s.contains('\\') || path_s.contains("//") {
        return Err((StatusCode::BAD_REQUEST, "ambiguous path"));
    }
    let mut i = 0;
    while i < path_b.len() {
        match path_b[i] {
            b'/' => i += 1,
            b'%' => {
                if i + 2 >= path_b.len() {
                    return Err((StatusCode::BAD_REQUEST, "bad pct"));
                }
                let (Some(hi), Some(lo)) = (hex_val(path_b[i + 1]), hex_val(path_b[i + 2])) else {
                    return Err((StatusCode::BAD_REQUEST, "bad pct hex"));
                };
                let d = (hi << 4) | lo;
                if d == 0 || d == b'/' || d == b'\\' || d < 0x20 || d == 0x7F {
                    return Err((StatusCode::BAD_REQUEST, "forbidden pct byte"));
                }
                i += 3;
            }
            b if is_pchar_unencoded(b) => i += 1,
            _ => return Err((StatusCode::BAD_REQUEST, "bad path char")),
        }
    }
    if let Some(qi) = q_pos {
        let qb = &origin[qi + 1..];
        let mut j = 0;
        while j < qb.len() {
            match qb[j] {
                b'/' | b'?' => j += 1,
                b'%' => {
                    if j + 2 >= qb.len() {
                        return Err((StatusCode::BAD_REQUEST, "bad query pct"));
                    }
                    let (Some(hi), Some(lo)) = (hex_val(qb[j + 1]), hex_val(qb[j + 2])) else {
                        return Err((StatusCode::BAD_REQUEST, "bad query hex"));
                    };
                    if ((hi << 4) | lo) == 0 {
                        return Err((StatusCode::BAD_REQUEST, "null query byte"));
                    }
                    j += 3;
                }
                b if is_pchar_unencoded(b) => j += 1,
                _ => return Err((StatusCode::BAD_REQUEST, "bad query char")),
            }
        }
    }
    if path_s[1..].split('/').any(|s| {
        s == "."
            || s == ".."
            || s.eq_ignore_ascii_case("%2e")
            || s.eq_ignore_ascii_case(".%2e")
            || s.eq_ignore_ascii_case("%2e.")
            || s.eq_ignore_ascii_case("%2e%2e")
    }) {
        return Err((StatusCode::BAD_REQUEST, "dot segment"));
    }

    let mut host_iter = req.headers().get_all(HOST).iter();
    let first = host_iter.next();
    if host_iter.next().is_some() {
        return Err((StatusCode::BAD_REQUEST, "duplicate Host"));
    }
    let eff = match (first, uri_auth, req.version()) {
        (Some(hv), Some(ua), _) => {
            if validate_authority(hv.as_bytes()).map_err(|r| (StatusCode::BAD_REQUEST, r))? != ua {
                return Err((StatusCode::BAD_REQUEST, "Host conflict"));
            }
            Some(ua)
        }
        (Some(hv), None, _) => {
            Some(validate_authority(hv.as_bytes()).map_err(|r| (StatusCode::BAD_REQUEST, r))?)
        }
        (None, _, Version::HTTP_11) => return Err((StatusCode::BAD_REQUEST, "missing Host")),
        (None, Some(ua), _) => Some(ua),
        (None, None, _) => None,
    };
    if let Some(ch) = eff {
        if let Ok(hv) = HeaderValue::from_str(&ch) {
            req.headers_mut().insert(HOST, hv);
        }
    }
    let clean =
        Uri::try_from(origin.as_ref()).map_err(|_| (StatusCode::BAD_REQUEST, "bad origin uri"))?;
    *req.uri_mut() = clean;
    Ok(req_seq)
}

pub fn sanitize_headers(headers: &mut HeaderMap) {
    let has_upgrade = headers.contains_key(UPGRADE);
    let mut keep_upgrade = false;
    let mut hop = Vec::new();
    for val in headers.get_all(CONNECTION) {
        for raw_tok in val.as_bytes().split(|&b| b == b',') {
            let tok = raw_tok.trim_ascii();
            if tok.is_empty() {
                continue;
            }
            if tok.eq_ignore_ascii_case(b"upgrade") && has_upgrade {
                keep_upgrade = true;
                continue;
            }
            if tok.eq_ignore_ascii_case(b"host")
                || tok.eq_ignore_ascii_case(b"content-length")
                || tok.eq_ignore_ascii_case(b"transfer-encoding")
                || tok.eq_ignore_ascii_case(b"content-type")
            {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(tok) {
                hop.push(name);
            }
        }
    }
    headers.remove(CONNECTION);
    if keep_upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    }
    for h in hop {
        headers.remove(&h);
    }
    for name in [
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
    ] {
        headers.remove(name);
    }
    let prefixed: Vec<HeaderName> = headers
        .keys()
        .filter(|n| {
            let s = n.as_str();
            s.starts_with("x-kastron-")
                || s.starts_with("x-ssl-client-")
                || s.starts_with("x-amzn-oidc-")
                || s.starts_with("cf-access-")
                || s.starts_with("x-auth-request-")
        })
        .cloned()
        .collect();
    for k in prefixed {
        headers.remove(&k);
    }
}
