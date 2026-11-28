use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use kastron::{
    AccessPolicy, KastronApp, KastronAppBuilder, KastronError, OpenApiInfo, RouteSpec,
    generate_openapi,
};
use serde_json::{Map, Value, json};

use crate::routes::{
    PATH_ECHO, PATH_HEALTH_WAL, PATH_SESSION_REVOKE, PATH_SESSION_VALIDATE, PATH_YIYAN,
};

pub const OPENAPI_SCHEME_API_KEY: &str = "api_key";
pub const OPENAPI_SCHEME_BEARER_API_KEY: &str = "bearer_api_key";
pub const OPENAPI_SCHEME_TOTP_TOKEN: &str = "totp_token";
pub const OPENAPI_SCHEME_SESSION_COOKIE: &str = "session_cookie";
pub const OPENAPI_SCHEME_SESSION_HEADER: &str = "session_header";

/// 构造包含完整双因子组合方案与会话凭据契约的 OpenAPI 3.1 元信息。
pub fn pilot_openapi_info(release_tag: &str) -> OpenApiInfo {
    OpenApiInfo::new("Kastron Hx-Api M5 Pilot", release_tag)
        .summary("Single-node 2C2G SQLite WAL and dual-factor API Key + TOTP pilot")
        .description(
            "Pilot business routes powered by Kastron, narrow storage traits, and HxErrorRenderer.",
        )
        .security_scheme(
            OPENAPI_SCHEME_API_KEY,
            json!({
                "type": "apiKey",
                "in": "header",
                "name": "X-API-Key",
                "description": "Primary API Key credential in '<key_id>.<secret>' format"
            }),
        )
        .security_scheme(
            OPENAPI_SCHEME_BEARER_API_KEY,
            json!({
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "<key_id>.<secret>",
                "description": "Alternative Authorization: Bearer <key_id>.<secret> header"
            }),
        )
        .security_scheme(
            OPENAPI_SCHEME_TOTP_TOKEN,
            json!({
                "type": "apiKey",
                "in": "header",
                "name": "X-TOTP-Token",
                "description": "Single-use 8-digit 30s RFC 6238 SHA-256 TOTP code"
            }),
        )
        .security_scheme(
            OPENAPI_SCHEME_SESSION_COOKIE,
            json!({
                "type": "apiKey",
                "in": "cookie",
                "name": "hx_session",
                "description": "HttpOnly session cookie issued by POST /api/v1/session/create"
            }),
        )
        .security_scheme(
            OPENAPI_SCHEME_SESSION_HEADER,
            json!({
                "type": "apiKey",
                "in": "header",
                "name": "x-hx-session",
                "description": "Explicit session token header for non-browser clients"
            }),
        )
}

/// 基于业务路由元数据生成并增强 OpenAPI 3.1 文档：
/// - 受保护路由显式声明 `api_key + totp_token` 组合方案及 `bearer_api_key + totp_token` 备选方案；
/// - 会话校验与吊销路由显式声明 `session_cookie` / `session_header` 备选安全方案与参数；
/// - `/api/v1/example/yiyan` 显式补充查询参数元数据。
pub(crate) fn enrich_pilot_openapi_doc(
    mut doc: Value,
    require_totp: bool,
    session_cookie_name: &str,
    protected_scheme_name: &str,
) -> Value {
    if let Some(schemes) = doc
        .pointer_mut("/components/securitySchemes")
        .and_then(Value::as_object_mut)
    {
        // 移除内核基于单一 verifier 名称生成的占位 scheme，替换为精确双因子组合方案。
        if protected_scheme_name != OPENAPI_SCHEME_API_KEY
            && protected_scheme_name != OPENAPI_SCHEME_BEARER_API_KEY
            && protected_scheme_name != OPENAPI_SCHEME_TOTP_TOKEN
        {
            schemes.remove(protected_scheme_name);
        }
        if let Some(cookie_scheme) = schemes
            .get_mut(OPENAPI_SCHEME_SESSION_COOKIE)
            .and_then(Value::as_object_mut)
        {
            cookie_scheme.insert(
                "name".to_owned(),
                Value::String(session_cookie_name.to_owned()),
            );
        }
    }

    let protected_security = if require_totp {
        json!([
            {
                OPENAPI_SCHEME_API_KEY: [],
                OPENAPI_SCHEME_TOTP_TOKEN: []
            },
            {
                OPENAPI_SCHEME_BEARER_API_KEY: [],
                OPENAPI_SCHEME_TOTP_TOKEN: []
            }
        ])
    } else {
        json!([
            { OPENAPI_SCHEME_API_KEY: [] },
            { OPENAPI_SCHEME_BEARER_API_KEY: [] }
        ])
    };

    let session_security = json!([
        { OPENAPI_SCHEME_SESSION_COOKIE: [] },
        { OPENAPI_SCHEME_SESSION_HEADER: [] }
    ]);

    let session_params = json!([
        {
            "name": session_cookie_name,
            "in": "cookie",
            "required": false,
            "description": "HttpOnly session cookie (required unless x-hx-session header is provided)",
            "schema": { "type": "string", "minLength": 1, "maxLength": 256 }
        },
        {
            "name": "x-hx-session",
            "in": "header",
            "required": false,
            "description": "Explicit session token header (required unless session cookie is provided)",
            "schema": { "type": "string", "minLength": 1, "maxLength": 256 }
        }
    ]);

    let yiyan_params = json!([
        {
            "name": "c",
            "in": "query",
            "required": false,
            "description": "Optional comma-separated quote categories (e.g. 'a,b')",
            "schema": { "type": "string" }
        },
        {
            "name": "min_length",
            "in": "query",
            "required": false,
            "description": "Minimum quote character length",
            "schema": { "type": "integer", "minimum": 0 }
        },
        {
            "name": "max_length",
            "in": "query",
            "required": false,
            "description": "Maximum quote character length",
            "schema": { "type": "integer", "minimum": 0 }
        },
        {
            "name": "encode",
            "in": "query",
            "required": false,
            "description": "Response format: 'json' (default) or 'text'",
            "schema": { "type": "string", "enum": ["json", "text"] }
        }
    ]);

    if let Some(paths) = doc.get_mut("paths").and_then(Value::as_object_mut) {
        for (path, method) in [(PATH_ECHO, "post"), (PATH_HEALTH_WAL, "get")] {
            if let Some(op) = paths
                .get_mut(path)
                .and_then(Value::as_object_mut)
                .and_then(|item| item.get_mut(method))
                .and_then(Value::as_object_mut)
            {
                op.insert("security".to_owned(), protected_security.clone());
            }
        }

        for (path, method) in [
            (PATH_SESSION_VALIDATE, "get"),
            (PATH_SESSION_REVOKE, "post"),
        ] {
            if let Some(op) = paths
                .get_mut(path)
                .and_then(Value::as_object_mut)
                .and_then(|item| item.get_mut(method))
                .and_then(Value::as_object_mut)
            {
                op.insert("security".to_owned(), session_security.clone());
                merge_parameters(op, &session_params);
            }
        }

        if let Some(op) = paths
            .get_mut(PATH_YIYAN)
            .and_then(Value::as_object_mut)
            .and_then(|item| item.get_mut("get"))
            .and_then(Value::as_object_mut)
        {
            merge_parameters(op, &yiyan_params);
        }
    }

    doc
}

fn merge_parameters(op: &mut Map<String, Value>, extra: &Value) {
    let Some(extra_arr) = extra.as_array() else {
        return;
    };
    let existing = op
        .entry("parameters".to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(arr) = existing.as_array_mut() {
        arr.extend(extra_arr.iter().cloned());
    }
}

/// 从已构建的 [`kastron::KastronApp`] 生成增强后的完整 OpenAPI 3.1 JSON 文档。
pub fn generate_pilot_openapi_document(
    app: &kastron::KastronApp,
    release_tag: &str,
    require_totp: bool,
    session_cookie_name: &str,
    protected_scheme_name: &str,
) -> Value {
    let info = pilot_openapi_info(release_tag);
    let base = generate_openapi(app, &info);
    enrich_pilot_openapi_doc(
        base,
        require_totp,
        session_cookie_name,
        protected_scheme_name,
    )
}

/// 在 [`KastronAppBuilder`] 上挂载增强后的 `GET /openapi.json` 路由（静态预生成，请求热路径零分配）。
pub(crate) fn mount_pilot_openapi_route(
    builder: KastronAppBuilder<()>,
    preview_app: &KastronApp,
    release_tag: &str,
    require_totp: bool,
    session_cookie_name: &str,
    protected_scheme_name: &str,
) -> KastronAppBuilder<()> {
    let enriched = generate_pilot_openapi_document(
        preview_app,
        release_tag,
        require_totp,
        session_cookie_name,
        protected_scheme_name,
    );
    let cached = Arc::new(OnceLock::<Bytes>::new());
    let encoded = serde_json::to_vec(&enriched)
        .map(Bytes::from)
        .unwrap_or_else(|_| Bytes::from_static(b"{}"));
    let _ = cached.set(encoded);

    let spec = RouteSpec::get(
        "kastron.openapi.json",
        "/openapi.json",
        AccessPolicy::public(),
    )
    .summary("OpenAPI 3.1 specification")
    .tag("openapi");

    builder.route(spec, move || {
        let cached = Arc::clone(&cached);
        async move {
            let body = cached
                .get()
                .cloned()
                .unwrap_or_else(|| Bytes::from_static(b"{}"));
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            headers.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            Ok::<(StatusCode, HeaderMap, Bytes), KastronError>((StatusCode::OK, headers, body))
        }
    })
}
