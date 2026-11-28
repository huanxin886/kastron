//! KV 路径段边界前缀匹配与 M6 规范 HTTP `(scheme, host, port)` 解析校验。

use std::collections::BTreeSet;

use crate::error::{DeployError, DeployResult};

/// 按精确相等或 `/` 路径段边界判断 KV 键（或子前缀）是否落入授权前缀之下。
///
/// 供 `ceiling` 裁决与 `agent` 运行期宿主拦截器共同使用：
/// - `prefix = "tenant/a"` 匹配 `"tenant/a"` 与 `"tenant/a/x"`，**绝不匹配** `"tenant/ab"`；
/// - `prefix = "tenant/a/"` 匹配 `"tenant/a/"` 与 `"tenant/a/x"`，不匹配 `"tenant/ab"`。
pub fn kv_key_matches_boundary_prefix(key: &str, prefix: &str) -> bool {
    if key.is_empty() || prefix.is_empty() {
        return false;
    }
    if key == prefix {
        return true;
    }
    if prefix.ends_with('/') {
        key.starts_with(prefix)
    } else {
        key.starts_with(prefix) && key.as_bytes().get(prefix.len()) == Some(&b'/')
    }
}

pub(crate) fn is_kv_prefix_covered(requested: &str, allowed_set: &[String]) -> bool {
    allowed_set
        .iter()
        .any(|allowed| kv_key_matches_boundary_prefix(requested, allowed))
}

/// 解析遵循 M6 语义的规范 HTTP 主机+端口条目。
///
/// - `"api.example.com"` -> `("api.example.com", None)`（仅放行 scheme 默认端口 80/443）；
/// - `"api.example.com:8443"` -> `("api.example.com", Some(8443))`；
/// - `"[2001:db8::1]:8443"` -> `("2001:db8::1", Some(8443))`。
pub fn parse_canonical_http_host(entry: &str) -> Result<(String, Option<u16>), &'static str> {
    if entry.is_empty()
        || entry.len() > 255
        || entry.contains('/')
        || entry.contains('@')
        || entry.contains('*')
        || entry.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("contains forbidden characters or invalid length");
    }

    if let Some(rest) = entry.strip_prefix('[') {
        let close = rest.find(']').ok_or("unclosed ipv6 bracket")?;
        let host = rest[..close].to_ascii_lowercase();
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid bracketed ipv6 literal")?;
        let tail = &rest[close + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            Some(parse_nonzero_port(
                tail.strip_prefix(':').ok_or("expected `:port` after `]`")?,
            )?)
        };
        return Ok((host, port));
    }

    match (entry.find(':'), entry.rfind(':')) {
        (None, None) => {
            validate_hostname_or_ipv4(entry)?;
            Ok((entry.to_ascii_lowercase(), None))
        }
        (Some(i), Some(j)) if i == j => {
            validate_hostname_or_ipv4(&entry[..i])?;
            Ok((
                entry[..i].to_ascii_lowercase(),
                Some(parse_nonzero_port(&entry[i + 1..])?),
            ))
        }
        _ => {
            entry
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| "malformed host or ipv6 literal")?;
            Ok((entry.to_ascii_lowercase(), None))
        }
    }
}

/// 校验运行期出站 HTTP 目标 `(scheme, host, port)` 是否严格落入已批准白名单。
///
/// 无端口条目仅放行对应协议默认端口（`http`=80、`https`=443）；显式端口仅放行该精确端口。
pub fn is_http_target_allowed_by_plan(
    scheme: &str,
    host: &str,
    port: u16,
    allowed_hosts: &[String],
) -> bool {
    if port == 0 || allowed_hosts.is_empty() {
        return false;
    }
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443u16
    } else if scheme.eq_ignore_ascii_case("http") {
        80u16
    } else {
        return false;
    };
    let normalized = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    allowed_hosts.iter().any(|entry| {
        let Ok((cap_host, cap_port)) = parse_canonical_http_host(entry) else {
            return false;
        };
        if cap_host != normalized {
            return false;
        }
        match cap_port {
            Some(p) => port == p,
            None => port == default_port,
        }
    })
}

/// 严格对齐 M6 语义的主机条目包含判断：无端口条目仅匹配无端口条目，显式端口仅匹配相同显式端口。
///
/// 禁止将无端口条目收窄为 `:80`/`:443`，避免在 M6 放行跨协议默认端口（如 `http://host:443`）。
pub(crate) fn is_http_host_covered(requested: &str, allowed_set: &[String]) -> DeployResult<bool> {
    let (req_host, req_port) = parse_canonical_http_host(requested).map_err(|r| {
        DeployError::InvalidEnvelope(format!("invalid http host `{requested}`: {r}"))
    })?;
    for allowed in allowed_set {
        let (cap_host, cap_port) = parse_canonical_http_host(allowed).map_err(|r| {
            DeployError::InvalidConfig(format!("invalid ceiling http host `{allowed}`: {r}"))
        })?;
        if req_host == cap_host && req_port == cap_port {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn normalize_canonical_hosts(hosts: &[String]) -> DeployResult<Vec<String>> {
    let mut set = BTreeSet::new();
    for raw in hosts {
        let (host, port) = parse_canonical_http_host(raw).map_err(|reason| {
            DeployError::InvalidEnvelope(format!("invalid http host `{raw}`: {reason}"))
        })?;
        set.insert(match (host.contains(':'), port) {
            (true, Some(p)) => format!("[{host}]:{p}"),
            (true, None) => format!("[{host}]"),
            (false, Some(p)) => format!("{host}:{p}"),
            (false, None) => host,
        });
    }
    Ok(set.into_iter().collect())
}

fn parse_nonzero_port(raw: &str) -> Result<u16, &'static str> {
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or("port must be within 1..=65535")
    } else {
        Err("port must be digits")
    }
}

fn validate_hostname_or_ipv4(host: &str) -> Result<(), &'static str> {
    let ok = !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    ok.then_some(()).ok_or("invalid hostname")
}
