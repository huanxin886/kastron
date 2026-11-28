use std::collections::HashSet;
use std::time::{Duration, Instant};

use axum::routing::MethodFilter;
use http::Method;
use tokio::sync::Semaphore;

use crate::core::spec::{BuildError, KastronConfig, MAX_ROUTE_PARAMS, MAX_TIMEOUT_DURATION};
use crate::core::types::RouteId;

/// Axum 0.8 内部保留参数名前缀（见 `axum::routing::url_params`），用户路由使用会被静默过滤。
const AXUM_PRIVATE_PARAM_PREFIX: &str = "__private__axum";

fn validate_timeout_field(field: &'static str, duration: Duration) -> Result<(), BuildError> {
    if duration.is_zero() {
        return Err(BuildError::InvalidConfig {
            field,
            reason: "must be greater than zero".to_owned(),
        });
    }
    if duration > MAX_TIMEOUT_DURATION
        || Instant::now().checked_add(duration).is_none()
        || tokio::time::Instant::now().checked_add(duration).is_none()
    {
        return Err(BuildError::InvalidConfig {
            field,
            reason: format!(
                "exceeds maximum representable timeout ({}s)",
                MAX_TIMEOUT_DURATION.as_secs()
            ),
        });
    }
    Ok(())
}

pub(crate) fn validate_config(cfg: &KastronConfig) -> Result<(), BuildError> {
    let invalid = |field, reason: String| BuildError::InvalidConfig { field, reason };
    if cfg.max_body_bytes == 0 {
        return Err(invalid(
            "max_body_bytes",
            "must be greater than 0".to_owned(),
        ));
    }
    if cfg.max_concurrency == 0 || cfg.max_concurrency > Semaphore::MAX_PERMITS {
        return Err(invalid(
            "max_concurrency",
            format!("must be in 1..={}", Semaphore::MAX_PERMITS),
        ));
    }
    if cfg.max_connections == 0 || cfg.max_connections > Semaphore::MAX_PERMITS {
        return Err(invalid(
            "max_connections",
            format!("must be in 1..={}", Semaphore::MAX_PERMITS),
        ));
    }
    if cfg.max_wait_queue > Semaphore::MAX_PERMITS
        || cfg
            .max_concurrency
            .checked_add(cfg.max_wait_queue)
            .is_none()
    {
        return Err(invalid(
            "max_wait_queue",
            format!("must not exceed {}", Semaphore::MAX_PERMITS),
        ));
    }
    validate_timeout_field("header_read_timeout", cfg.header_read_timeout)?;
    validate_timeout_field("body_read_timeout", cfg.body_read_timeout)?;
    validate_timeout_field("handler_header_timeout", cfg.handler_header_timeout)?;
    validate_timeout_field("stream_idle_timeout", cfg.stream_idle_timeout)?;
    Ok(())
}

pub(crate) fn validate_group_prefix(prefix: &str) -> Result<(), BuildError> {
    let bad = |reason: &str| BuildError::InvalidGroupPrefix {
        prefix: prefix.to_owned(),
        reason: reason.to_owned(),
    };
    if prefix.is_empty() || !prefix.starts_with('/') {
        return Err(bad("group prefix must start with '/'"));
    }
    if prefix.len() > 1 && prefix.ends_with('/') {
        return Err(bad("non-root group prefix must not end with '/'"));
    }
    let info = parse_and_validate_route_template(prefix).map_err(|reason| {
        BuildError::InvalidGroupPrefix {
            prefix: prefix.to_owned(),
            reason,
        }
    })?;
    if info.has_catch_all {
        return Err(bad("group prefix must not contain wildcard captures"));
    }
    Ok(())
}

/// 纯前缀拼接：仅当父组为根 `"/"` 时作为恒等前缀，其余非根组一律保留子路由声明的尾斜杠（含 `"/"` -> `"/v1/"`）。
pub(crate) fn join_group_path(prefix: &str, child: &str) -> String {
    if prefix == "/" {
        child.to_owned()
    } else {
        format!("{prefix}{child}")
    }
}

pub(crate) struct TemplateValidationInfo {
    pub(crate) has_catch_all: bool,
}

pub(crate) fn validate_route_template_syntax(path: &str) -> Result<(), String> {
    parse_and_validate_route_template(path).map(|_| ())
}

fn parse_and_validate_route_template(path: &str) -> Result<TemplateValidationInfo, String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err("path must start with '/'".to_owned());
    }
    if path.contains("//") {
        return Err("path must not contain duplicate slashes '//'".to_owned());
    }
    if path.contains('\\') || path.contains('?') || path.contains('#') {
        return Err("path must not contain '\\', '?', or '#'".to_owned());
    }
    if path.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err("path must contain only printable ASCII URI characters".to_owned());
    }

    let segments: Vec<&str> = path[1..].split('/').collect();
    let mut normal_param_count = 0usize;
    let mut has_catch_all = false;
    let mut seen_params: HashSet<&str> = HashSet::new();

    for (seg_idx, &segment) in segments.iter().enumerate() {
        let is_last_segment = seg_idx + 1 == segments.len();
        if path != "/" && crate::http::edge::is_ambiguous_dot_segment(segment) {
            return Err("path must not contain dot or encoded-dot segments".to_owned());
        }
        if segment.starts_with(':') {
            return Err(
                "legacy ':param' syntax is not supported in Axum 0.8; use '{param}' instead"
                    .to_owned(),
            );
        }
        if segment.starts_with('*') {
            return Err(
                "legacy '*wildcard' syntax is not supported in Axum 0.8; use '{*wildcard}' instead"
                    .to_owned(),
            );
        }

        validate_template_segment(
            segment,
            is_last_segment,
            &mut normal_param_count,
            &mut has_catch_all,
            &mut seen_params,
        )?;
    }

    Ok(TemplateValidationInfo { has_catch_all })
}

fn validate_template_segment<'a>(
    segment: &'a str,
    is_last_segment: bool,
    normal_param_count: &mut usize,
    has_catch_all: &mut bool,
    seen_params: &mut HashSet<&'a str>,
) -> Result<(), String> {
    let bytes = segment.as_bytes();
    let mut i = 0usize;
    let mut captures_in_segment = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    // `{{` 虽然在 matchit 中表示转义字面 `{`，但未编码 `{` 违反 RFC 3986 且会被 Edge 必拒。
                    return Err(
                        "literal '{' is rejected at Edge per RFC 3986; percent-encode as '%7B'"
                            .to_owned(),
                    );
                }
                let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'}') else {
                    return Err("unclosed route parameter brace '{'".to_owned());
                };
                let close_idx = i + 1 + rel_end;
                let raw_param = &segment[i + 1..close_idx];
                if raw_param.is_empty() {
                    return Err("route parameter name must not be empty".to_owned());
                }
                if raw_param.contains('{') {
                    return Err("nested '{' inside route parameter is invalid".to_owned());
                }

                captures_in_segment += 1;
                if captures_in_segment > 1 {
                    return Err(
                        "at most one parameter capture is allowed per path segment".to_owned()
                    );
                }

                let (is_wildcard, param_name) = if let Some(stripped) = raw_param.strip_prefix('*')
                {
                    (true, stripped)
                } else {
                    (false, raw_param)
                };

                if param_name.is_empty() {
                    return Err("wildcard parameter name must not be empty".to_owned());
                }
                if param_name.starts_with(AXUM_PRIVATE_PARAM_PREFIX) {
                    return Err(format!(
                        "route parameter '{param_name}' uses reserved Axum internal prefix '{AXUM_PRIVATE_PARAM_PREFIX}'"
                    ));
                }
                if !seen_params.insert(param_name) {
                    return Err(format!("duplicate route parameter name '{param_name}'"));
                }

                if is_wildcard {
                    if !is_last_segment || close_idx + 1 != bytes.len() {
                        return Err(
                            "catch-all '{*param}' must be at the very end of the final segment"
                                .to_owned(),
                        );
                    }
                    *has_catch_all = true;
                } else {
                    *normal_param_count += 1;
                    if *normal_param_count > MAX_ROUTE_PARAMS {
                        return Err(format!(
                            "route exceeds maximum of {MAX_ROUTE_PARAMS} path parameters"
                        ));
                    }
                }

                i = close_idx + 1;
            }
            b'}' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    return Err(
                        "literal '}' is rejected at Edge per RFC 3986; percent-encode as '%7D'"
                            .to_owned(),
                    );
                }
                return Err("unmatched closing brace '}' in route path".to_owned());
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("malformed percent-encoding in route template literal".to_owned());
                }
                let (Some(hi), Some(lo)) = (
                    crate::http::edge::hex_val(bytes[i + 1]),
                    crate::http::edge::hex_val(bytes[i + 2]),
                ) else {
                    return Err("malformed percent-encoding in route template literal".to_owned());
                };
                let decoded = (hi << 4) | lo;
                if decoded == 0x00
                    || decoded == b'/'
                    || decoded == b'\\'
                    || decoded < 0x20
                    || decoded == 0x7F
                {
                    return Err(
                        "route template literal contains encoded separator or control byte rejected at Edge"
                            .to_owned(),
                    );
                }
                i += 3;
            }
            b => {
                if !crate::http::edge::is_rfc3986_pchar_unencoded(b) {
                    return Err(format!(
                        "invalid RFC 3986 path character '{}' in route template literal",
                        b as char
                    ));
                }
                i += 1;
            }
        }
    }

    Ok(())
}

pub(crate) fn classify_matchit_error(
    route_id: &RouteId,
    path: &str,
    err: matchit::InsertError,
) -> BuildError {
    match err {
        matchit::InsertError::Conflict { .. } => BuildError::ConflictingRoutePath {
            route_id: route_id.to_string(),
            path: path.to_owned(),
            reason: err.to_string(),
        },
        _ => BuildError::InvalidRoutePath {
            route_id: route_id.to_string(),
            path: path.to_owned(),
            reason: err.to_string(),
        },
    }
}

pub(crate) fn method_to_filter(method: &Method) -> Option<MethodFilter> {
    match *method {
        Method::GET => Some(MethodFilter::GET),
        Method::POST => Some(MethodFilter::POST),
        Method::PUT => Some(MethodFilter::PUT),
        Method::PATCH => Some(MethodFilter::PATCH),
        Method::DELETE => Some(MethodFilter::DELETE),
        Method::HEAD => Some(MethodFilter::HEAD),
        Method::OPTIONS => Some(MethodFilter::OPTIONS),
        Method::TRACE => Some(MethodFilter::TRACE),
        Method::CONNECT => Some(MethodFilter::CONNECT),
        _ => None,
    }
}

/// 路由路径参数结构描述（显式区分普通单段参数与 `{*rest}` 通配跨段参数）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouteParamDescriptor {
    pub(crate) name: String,
    pub(crate) is_catch_all: bool,
}

/// 按声明顺序提取已校验路由模板中的全部参数及通配标记。
pub(crate) fn extract_route_params_detailed(path: &str) -> Vec<RouteParamDescriptor> {
    let mut params = Vec::new();
    let bytes = path.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'}') {
                let raw = &path[i + 1..i + 1 + rel_end];
                let (is_catch_all, clean) = match raw.strip_prefix('*') {
                    Some(rest) => (true, rest),
                    None => (false, raw),
                };
                if !clean.is_empty() {
                    params.push(RouteParamDescriptor {
                        name: clean.to_owned(),
                        is_catch_all,
                    });
                }
                i += rel_end + 2;
                continue;
            }
        }
        i += 1;
    }
    params
}

/// 按声明顺序提取已校验路由模板中的全部参数名（剥离 `{*wildcard}` 的前导 `*`）。
pub fn extract_route_param_names(path: &str) -> Vec<String> {
    extract_route_params_detailed(path)
        .into_iter()
        .map(|p| p.name)
        .collect()
}
