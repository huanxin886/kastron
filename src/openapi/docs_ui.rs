use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY, VARY, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue};

/// `/docs` 交互文档页渲染模式。
///
/// 强烈推荐默认使用 [`DocsUiMode::InlineMinimal`]：零外部 CDN 依赖、离线可用、
/// 无第三方同源脚本供应链风险。若必须使用外部 CDN，必须显式固定不可变 HTTPS 版本 URL
/// 并提供合法 Subresource Integrity（SRI）哈希。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocsUiMode {
    InlineMinimal,
    ScalarCdn {
        script_url: String,
        integrity: String,
    },
    SwaggerCdn {
        css_url: String,
        css_integrity: String,
        bundle_js_url: String,
        bundle_js_integrity: String,
    },
}

impl DocsUiMode {
    /// 构造带不可变 HTTPS 版本 URL 与 SRI 完整性校验值的 Scalar CDN 模式。
    pub fn scalar_cdn_pinned(
        script_url: impl Into<String>,
        integrity: impl Into<String>,
    ) -> Result<Self, String> {
        let script_url = script_url.into();
        let integrity = integrity.into();
        validate_pinned_https_url(&script_url, "script_url")?;
        validate_sri_integrity(&integrity, "integrity")?;
        Ok(Self::ScalarCdn {
            script_url,
            integrity,
        })
    }

    /// 构造带不可变 HTTPS 版本 URL 与 SRI 完整性校验值的 Swagger UI CDN 模式。
    pub fn swagger_cdn_pinned(
        css_url: impl Into<String>,
        css_integrity: impl Into<String>,
        bundle_js_url: impl Into<String>,
        bundle_js_integrity: impl Into<String>,
    ) -> Result<Self, String> {
        let css_url = css_url.into();
        let css_integrity = css_integrity.into();
        let bundle_js_url = bundle_js_url.into();
        let bundle_js_integrity = bundle_js_integrity.into();
        validate_pinned_https_url(&css_url, "css_url")?;
        validate_sri_integrity(&css_integrity, "css_integrity")?;
        validate_pinned_https_url(&bundle_js_url, "bundle_js_url")?;
        validate_sri_integrity(&bundle_js_integrity, "bundle_js_integrity")?;
        Ok(Self::SwaggerCdn {
            css_url,
            css_integrity,
            bundle_js_url,
            bundle_js_integrity,
        })
    }
}

fn validate_pinned_https_url(url: &str, field: &str) -> Result<(), String> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(format!("{field} must use pinned https:// origin"));
    };
    if rest.is_empty()
        || url
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7F || matches!(b, b'"' | b'\'' | b'<' | b'>'))
    {
        return Err(format!("{field} contains invalid URL characters"));
    }
    if url.contains("@latest") {
        return Err(format!(
            "{field} must pin an immutable version, not '@latest'"
        ));
    }
    let Some((authority, path)) = rest.split_once('/') else {
        return Err(format!(
            "{field} must contain an explicit versioned asset path"
        ));
    };
    if !is_valid_https_authority(authority) {
        return Err(format!(
            "{field} authority must be a valid host[:port] without userinfo or CSP delimiters"
        ));
    }
    if path.is_empty() || !has_semver_like_pin(path) {
        return Err(format!(
            "{field} must pin an explicit immutable version (e.g. '@1.2.3' or '/1.2.3/')"
        ));
    }
    Ok(())
}

/// 严格校验 HTTPS origin 的 `host[:port]`，阻断 `;` / `,` / `@` / `?` / `#` 等字符向 `Content-Security-Policy` 注入指令。
fn is_valid_https_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.len() > 255 {
        return false;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(is_valid_port_str);
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port) = port_opt {
        if !is_valid_port_str(port) {
            return false;
        }
    }
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_valid_port_str(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// 要求资产路径包含显式三段语义版本号（`major.minor.patch`），防止主版本浮动导致供应链漂移。
fn has_semver_like_pin(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let mut j = i;
            let mut dots = 0usize;
            let mut prev_dot = false;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                if bytes[j] == b'.' {
                    if prev_dot {
                        break;
                    }
                    dots += 1;
                    prev_dot = true;
                } else {
                    prev_dot = false;
                }
                j += 1;
            }
            if dots >= 2 && !prev_dot {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn validate_sri_integrity(sri: &str, field: &str) -> Result<(), String> {
    let digest = sri
        .strip_prefix("sha256-")
        .or_else(|| sri.strip_prefix("sha384-"))
        .or_else(|| sri.strip_prefix("sha512-"))
        .ok_or_else(|| format!("{field} must be a valid SRI hash (sha256-/sha384-/sha512-)"))?;
    if digest.len() < 32
        || !digest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(format!("{field} contains an invalid base64 SRI digest"));
    }
    Ok(())
}

fn extract_https_origin(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host_port = rest.split('/').next()?;
    if host_port.is_empty() {
        return None;
    }
    Some(format!("https://{host_port}"))
}

/// 为 `/openapi.json` 响应附加内容安全头与受保护文档防共享缓存头（覆盖隐式 `HEAD`）。
pub(crate) fn apply_json_security_headers(headers: &mut HeaderMap, is_protected: bool) {
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if is_protected {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
        headers.insert(VARY, HeaderValue::from_static("Authorization, X-API-Key"));
    }
}

/// 为 `/docs` HTML 响应附加 `nosniff`、受保护防缓存头、`Referrer-Policy` 与 `Content-Security-Policy`。
pub(crate) fn apply_docs_security_headers(
    headers: &mut HeaderMap,
    is_protected: bool,
    mode: &DocsUiMode,
) {
    apply_json_security_headers(headers, is_protected);
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));

    let csp = match resolved_mode(mode) {
        DocsUiMode::InlineMinimal => {
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'".to_owned()
        }
        DocsUiMode::ScalarCdn { script_url, .. } => {
            let origin = extract_https_origin(&script_url).unwrap_or_default();
            format!(
                "default-src 'none'; script-src {origin}; style-src {origin} 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
            )
        }
        DocsUiMode::SwaggerCdn {
            css_url,
            bundle_js_url,
            ..
        } => {
            let css_origin = extract_https_origin(&css_url).unwrap_or_default();
            let js_origin = extract_https_origin(&bundle_js_url).unwrap_or_default();
            format!(
                "default-src 'none'; script-src {js_origin} 'unsafe-inline'; style-src {css_origin} 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
            )
        }
    };
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(CONTENT_SECURITY_POLICY, val);
    }
}

/// 若调用方绕过构造器手工填入非法 CDN URL 或缺失 SRI，安全降级回 `InlineMinimal`。
fn resolved_mode(mode: &DocsUiMode) -> DocsUiMode {
    match mode {
        DocsUiMode::InlineMinimal => DocsUiMode::InlineMinimal,
        DocsUiMode::ScalarCdn {
            script_url,
            integrity,
        } => {
            if validate_pinned_https_url(script_url, "script_url").is_ok()
                && validate_sri_integrity(integrity, "integrity").is_ok()
            {
                mode.clone()
            } else {
                DocsUiMode::InlineMinimal
            }
        }
        DocsUiMode::SwaggerCdn {
            css_url,
            css_integrity,
            bundle_js_url,
            bundle_js_integrity,
        } => {
            if validate_pinned_https_url(css_url, "css_url").is_ok()
                && validate_sri_integrity(css_integrity, "css_integrity").is_ok()
                && validate_pinned_https_url(bundle_js_url, "bundle_js_url").is_ok()
                && validate_sri_integrity(bundle_js_integrity, "bundle_js_integrity").is_ok()
            {
                mode.clone()
            } else {
                DocsUiMode::InlineMinimal
            }
        }
    }
}

pub(crate) fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn render_docs_html(title: &str, json_path: &str, mode: &DocsUiMode) -> String {
    let safe_title = escape_html(title);
    let safe_json_attr = escape_html(json_path);
    let safe_json_js = serde_json::to_string(json_path)
        .unwrap_or_else(|_| "\"/openapi.json\"".to_owned())
        .replace('<', "\\u003c");

    match resolved_mode(mode) {
        DocsUiMode::InlineMinimal => format!(
            r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_title} - API Docs</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 960px; padding: 0 1rem; color: #1f2937; }}
    header {{ border-bottom: 1px solid #e5e7eb; padding-bottom: 1rem; margin-bottom: 1.5rem; }}
    .op {{ border: 1px solid #e5e7eb; border-radius: 6px; padding: 0.75rem 1rem; margin-bottom: 0.75rem; }}
    .method {{ font-weight: 700; text-transform: uppercase; margin-right: 0.5rem; }}
    pre {{ background: #f9fafb; padding: 1rem; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }}
  </style>
</head>
<body>
  <header>
    <h1>{safe_title}</h1>
    <p>OpenAPI 3.1 JSON: <a href="{safe_json_attr}">{safe_json_attr}</a></p>
  </header>
  <main id="ops">Loading OpenAPI specification...</main>
  <details><summary>Raw OpenAPI 3.1 Document</summary><pre id="raw"></pre></details>
  <script>
    fetch({safe_json_js}, {{ credentials: 'same-origin' }}).then(r => {{
      if (!r.ok) throw new Error('HTTP ' + r.status + ' (authentication may be required)');
      return r.json();
    }}).then(spec => {{
      document.getElementById('raw').textContent = JSON.stringify(spec, null, 2);
      const root = document.getElementById('ops');
      root.textContent = '';
      const paths = spec.paths || {{}};
      Object.keys(paths).forEach(p => {{
        Object.keys(paths[p]).forEach(m => {{
          const div = document.createElement('div');
          div.className = 'op';
          const badge = document.createElement('span');
          badge.className = 'method';
          badge.textContent = m;
          const code = document.createElement('code');
          code.textContent = p + (paths[p][m].summary ? ' — ' + paths[p][m].summary : '');
          div.appendChild(badge);
          div.appendChild(code);
          root.appendChild(div);
        }});
      }});
    }}).catch(err => {{
      document.getElementById('ops').textContent = 'Failed to load specification: ' + err;
    }});
  </script>
</body>
</html>"#
        ),
        DocsUiMode::ScalarCdn {
            script_url,
            integrity,
        } => {
            let safe_script = escape_html(&script_url);
            let safe_sri = escape_html(&integrity);
            format!(
                r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_title} - API Reference</title>
</head>
<body>
  <script id="api-reference" data-url="{safe_json_attr}"></script>
  <script src="{safe_script}" integrity="{safe_sri}" crossorigin="anonymous" referrerpolicy="no-referrer"></script>
</body>
</html>"#
            )
        }
        DocsUiMode::SwaggerCdn {
            css_url,
            css_integrity,
            bundle_js_url,
            bundle_js_integrity,
        } => {
            let safe_css = escape_html(&css_url);
            let safe_css_sri = escape_html(&css_integrity);
            let safe_js = escape_html(&bundle_js_url);
            let safe_js_sri = escape_html(&bundle_js_integrity);
            format!(
                r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_title} - Swagger UI</title>
  <link rel="stylesheet" href="{safe_css}" integrity="{safe_css_sri}" crossorigin="anonymous" referrerpolicy="no-referrer">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="{safe_js}" integrity="{safe_js_sri}" crossorigin="anonymous" referrerpolicy="no-referrer"></script>
  <script>
    window.ui = SwaggerUIBundle({{ url: {safe_json_js}, dom_id: '#swagger-ui' }});
  </script>
</body>
</html>"#
            )
        }
    }
}
