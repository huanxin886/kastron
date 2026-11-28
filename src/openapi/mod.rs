pub mod docs_ui;
pub mod fixture;
mod fixture_eval;
mod fixture_schema;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderValue, Method, StatusCode, header};
use serde_json::{Map, Value, json};

use crate::auth::AccessPolicy;
use crate::core::error::KastronError;
use crate::core::router::{KastronApp, KastronAppBuilder};
use crate::core::spec::{
    PayloadSchemaMetadata, RouteMetadata, RouteSpec, extract_route_params_detailed,
};
use crate::core::types::RouteId;
use crate::schema::{FieldViolation, KastronSchema as _};

pub use docs_ui::DocsUiMode;
pub use fixture::{
    ExampleValidationSummary, SchemaExampleError, validate_openapi_document,
    validate_schema_examples,
};

pub const DEFAULT_OPENAPI_JSON_PATH: &str = "/openapi.json";
pub const DEFAULT_OPENAPI_DOCS_PATH: &str = "/docs";
pub const DEFAULT_OPENAPI_JSON_ROUTE_ID: &str = "kastron.openapi.json";
pub const DEFAULT_OPENAPI_DOCS_ROUTE_ID: &str = "kastron.openapi.docs";

/// OpenAPI 3.1 `servers` 条目。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenApiServer {
    pub url: String,
    pub description: Option<String>,
}

/// OpenAPI 3.1 文档顶层元信息与可选安全方案覆盖。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenApiInfo {
    pub title: String,
    pub version: String,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub servers: Vec<OpenApiServer>,
    pub security_schemes: BTreeMap<String, Value>,
}

impl OpenApiInfo {
    pub fn new(title: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            version: version.into(),
            summary: None,
            description: None,
            servers: Vec::new(),
            security_schemes: BTreeMap::new(),
        }
    }

    pub fn summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn server(mut self, url: impl Into<String>, description: Option<String>) -> Self {
        self.servers.push(OpenApiServer {
            url: url.into(),
            description,
        });
        self
    }

    /// 显式覆盖指定鉴权方案名对应的 OpenAPI 3.1 `SecuritySchemeObject`。
    pub fn security_scheme(mut self, scheme_name: impl Into<String>, scheme_spec: Value) -> Self {
        self.security_schemes
            .insert(scheme_name.into(), scheme_spec);
        self
    }
}

/// 挂载 OpenAPI 3.1 JSON 与文档查看器路由的显式配置。
///
/// 故意不实现 `Default`，强制调用方显式指定 [`AccessPolicy`]，杜绝文档接口意外绕过鉴权策略。
#[derive(Clone, Debug)]
pub struct OpenApiConfig {
    pub info: OpenApiInfo,
    pub access: AccessPolicy,
    pub json_path: String,
    pub json_route_id: RouteId,
    pub docs_path: Option<String>,
    pub docs_route_id: RouteId,
    pub docs_ui: DocsUiMode,
    pub include_self_routes: bool,
}

impl OpenApiConfig {
    pub fn new(info: OpenApiInfo, access: AccessPolicy) -> Self {
        Self {
            info,
            access,
            json_path: DEFAULT_OPENAPI_JSON_PATH.to_owned(),
            json_route_id: RouteId::from(DEFAULT_OPENAPI_JSON_ROUTE_ID),
            docs_path: Some(DEFAULT_OPENAPI_DOCS_PATH.to_owned()),
            docs_route_id: RouteId::from(DEFAULT_OPENAPI_DOCS_ROUTE_ID),
            docs_ui: DocsUiMode::InlineMinimal,
            include_self_routes: false,
        }
    }

    pub fn json_path(mut self, path: impl Into<String>) -> Self {
        self.json_path = path.into();
        self
    }

    pub fn json_route_id(mut self, id: impl Into<RouteId>) -> Self {
        self.json_route_id = id.into();
        self
    }

    pub fn docs_path(mut self, path: impl Into<String>) -> Self {
        self.docs_path = Some(path.into());
        self
    }

    pub fn docs_route_id(mut self, id: impl Into<RouteId>) -> Self {
        self.docs_route_id = id.into();
        self
    }

    pub fn without_docs(mut self) -> Self {
        self.docs_path = None;
        self
    }

    pub fn docs_ui(mut self, mode: DocsUiMode) -> Self {
        self.docs_ui = mode;
        self
    }

    pub fn include_self_routes(mut self, include: bool) -> Self {
        self.include_self_routes = include;
        self
    }
}

/// 纯静态遍历已构建应用的只读路由元数据，生成规范 OpenAPI 3.1.0 文档（零业务 handler 调用）。
pub fn generate_openapi(app: &KastronApp, info: &OpenApiInfo) -> Value {
    generate_openapi_from_routes(app.routes(), info, &BTreeSet::new(), false)
        .expect("unchecked openapi generation never fails")
}

/// 严格校验并生成 OpenAPI 3.1.0 文档：检测重复 `operationId`、不支持的 `CONNECT` 操作、
/// 同名不同 Schema 冲突与非法组件键。
pub fn try_generate_openapi(
    app: &KastronApp,
    info: &OpenApiInfo,
) -> Result<Value, SchemaExampleError> {
    generate_openapi_from_routes(app.routes(), info, &BTreeSet::new(), true)
}

pub(crate) fn is_valid_oas_component_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn is_supported_openapi_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET
            | Method::PUT
            | Method::POST
            | Method::DELETE
            | Method::OPTIONS
            | Method::HEAD
            | Method::PATCH
            | Method::TRACE
    )
}

pub(crate) fn generate_openapi_from_routes(
    routes: &[RouteMetadata],
    info: &OpenApiInfo,
    excluded_ids: &BTreeSet<RouteId>,
    strict: bool,
) -> Result<Value, SchemaExampleError> {
    let mut paths_map: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut used_schemes: BTreeSet<String> = BTreeSet::new();
    let mut named_schemas: BTreeMap<String, Value> = BTreeMap::new();
    let mut seen_operation_ids: BTreeSet<String> = BTreeSet::new();

    named_schemas.insert("FieldViolation".to_owned(), FieldViolation::json_schema());
    named_schemas.insert("KastronErrorEnvelope".to_owned(), standard_error_schema());
    named_schemas.insert(
        "KastronValidationErrorEnvelope".to_owned(),
        validation_error_schema(),
    );

    for route in routes {
        if excluded_ids.contains(&route.id) {
            continue;
        }

        if !is_supported_openapi_method(&route.method) {
            if strict {
                return Err(SchemaExampleError::InvalidOpenApi {
                    reason: format!(
                        "route '{}' uses HTTP method '{}' which is not supported by OpenAPI 3.1 Path Item",
                        route.id, route.method
                    ),
                });
            }
            continue;
        }

        let op_key = route.method.as_str().to_ascii_lowercase();
        let mut operation = Map::new();

        let op_id = route
            .operation_id
            .clone()
            .unwrap_or_else(|| route.id.to_string());
        if !seen_operation_ids.insert(op_id.clone()) && strict {
            return Err(SchemaExampleError::InvalidOpenApi {
                reason: format!(
                    "duplicate OpenAPI operationId '{op_id}' on route '{}'",
                    route.id
                ),
            });
        }
        operation.insert("operationId".to_owned(), Value::String(op_id));

        if let Some(summary) = &route.summary {
            operation.insert("summary".to_owned(), Value::String(summary.clone()));
        }
        if let Some(desc) = &route.description {
            operation.insert("description".to_owned(), Value::String(desc.clone()));
        }
        if !route.tags.is_empty() {
            operation.insert(
                "tags".to_owned(),
                Value::Array(route.tags.iter().cloned().map(Value::String).collect()),
            );
        }
        if route.deprecated {
            operation.insert("deprecated".to_owned(), Value::Bool(true));
        }

        let param_descriptors = extract_route_params_detailed(&route.path);
        let mut route_has_catch_all = false;
        if !param_descriptors.is_empty() {
            let params: Vec<Value> = param_descriptors
                .into_iter()
                .map(|param| {
                    if param.is_catch_all {
                        route_has_catch_all = true;
                        json!({
                            "name": param.name,
                            "in": "path",
                            "required": true,
                            "description": "Kastron catch-all multi-segment path parameter (non-standard OAS 3.1 capture)",
                            "x-kastron-catch-all": true,
                            "schema": { "type": "string" }
                        })
                    } else {
                        json!({
                            "name": param.name,
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        })
                    }
                })
                .collect();
            operation.insert("parameters".to_owned(), Value::Array(params));
        }
        if route_has_catch_all {
            operation.insert("x-kastron-catch-all".to_owned(), Value::Bool(true));
        }

        if let AccessPolicy::Protected(scheme) = &route.access {
            let scheme_str = scheme.to_string();
            if strict && !is_valid_oas_component_key(&scheme_str) {
                return Err(SchemaExampleError::InvalidOpenApi {
                    reason: format!(
                        "security scheme key '{scheme_str}' violates OpenAPI 3.1 component key pattern"
                    ),
                });
            }
            used_schemes.insert(scheme_str.clone());
            let mut sec_req = Map::new();
            sec_req.insert(scheme_str, Value::Array(Vec::new()));
            operation.insert(
                "security".to_owned(),
                Value::Array(vec![Value::Object(sec_req)]),
            );
        }

        if let Some(req_meta) = &route.request_schema {
            let lifted = register_and_lift_payload_schema(&mut named_schemas, req_meta, strict)?;
            let media = build_media_type_object(lifted, req_meta.example.as_ref());
            let mut content = Map::new();
            content.insert(req_meta.content_type.to_string(), media);
            operation.insert(
                "requestBody".to_owned(),
                json!({
                    "required": true,
                    "content": Value::Object(content),
                }),
            );
        }

        let responses = build_operation_responses(route, &mut named_schemas, strict)?;
        operation.insert("responses".to_owned(), Value::Object(responses));

        // OpenAPI 3.1 要求路径模板占位符名与 `parameters[].name` 严格一致，需剥离 Axum 通配符前导 `*`。
        let openapi_path = normalize_openapi_path(&route.path);
        paths_map
            .entry(openapi_path)
            .or_default()
            .insert(op_key, Value::Object(operation));
    }

    let mut info_obj = Map::new();
    info_obj.insert("title".to_owned(), Value::String(info.title.clone()));
    info_obj.insert("version".to_owned(), Value::String(info.version.clone()));
    if let Some(summary) = &info.summary {
        info_obj.insert("summary".to_owned(), Value::String(summary.clone()));
    }
    if let Some(desc) = &info.description {
        info_obj.insert("description".to_owned(), Value::String(desc.clone()));
    }

    let mut paths_json = Map::new();
    for (path, ops) in paths_map {
        paths_json.insert(path, Value::Object(ops));
    }

    let mut components = Map::new();
    let mut schemas_json = Map::new();
    for (name, schema) in named_schemas {
        schemas_json.insert(name, schema);
    }
    components.insert("schemas".to_owned(), Value::Object(schemas_json));

    if !used_schemes.is_empty() || !info.security_schemes.is_empty() {
        let mut sec_schemes = Map::new();
        for (explicit_name, explicit_val) in &info.security_schemes {
            if strict && !is_valid_oas_component_key(explicit_name) {
                return Err(SchemaExampleError::InvalidOpenApi {
                    reason: format!(
                        "security scheme key '{explicit_name}' violates OpenAPI 3.1 component key pattern"
                    ),
                });
            }
            sec_schemes.insert(explicit_name.clone(), explicit_val.clone());
        }
        for scheme in used_schemes {
            sec_schemes
                .entry(scheme.clone())
                .or_insert_with(|| infer_default_security_scheme(&scheme));
        }
        components.insert("securitySchemes".to_owned(), Value::Object(sec_schemes));
    }

    let mut root = Map::new();
    root.insert("openapi".to_owned(), Value::String("3.1.0".to_owned()));
    root.insert("info".to_owned(), Value::Object(info_obj));
    if !info.servers.is_empty() {
        let servers: Vec<Value> = info
            .servers
            .iter()
            .map(|srv| {
                let mut m = Map::new();
                m.insert("url".to_owned(), Value::String(srv.url.clone()));
                if let Some(d) = &srv.description {
                    m.insert("description".to_owned(), Value::String(d.clone()));
                }
                Value::Object(m)
            })
            .collect();
        root.insert("servers".to_owned(), Value::Array(servers));
    }
    root.insert("paths".to_owned(), Value::Object(paths_json));
    root.insert("components".to_owned(), Value::Object(components));

    Ok(Value::Object(root))
}

fn normalize_openapi_path(path: &str) -> String {
    if !path.contains("{*") {
        return path.to_owned();
    }
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push('{');
            i += 2;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn register_and_lift_payload_schema(
    named_schemas: &mut BTreeMap<String, Value>,
    meta: &PayloadSchemaMetadata,
    strict: bool,
) -> Result<Value, SchemaExampleError> {
    let lifted = fixture_schema::lift_defs_into_components(&meta.schema, named_schemas, strict)?;
    let Some(name) = meta.schema_name.as_deref() else {
        return Ok(lifted);
    };
    // 若根 Schema 在提升 `$defs` 后已是纯 `$ref`（真实定义已提升入 `components.schemas`），绝不写回自指 `$ref`。
    let is_direct_ref = lifted
        .as_object()
        .is_some_and(|obj| obj.len() == 1 && obj.contains_key("$ref"));
    let is_composite = !is_direct_ref
        && lifted
            .as_object()
            .is_some_and(|obj| obj.contains_key("properties") || obj.contains_key("oneOf"));
    if !is_composite {
        return Ok(lifted);
    }
    if strict && !is_valid_oas_component_key(name) {
        return Err(SchemaExampleError::InvalidOpenApi {
            reason: format!(
                "component schema key '{name}' violates OpenAPI 3.1 key regex ^[a-zA-Z0-9._-]+$"
            ),
        });
    }
    if let Some(existing) = named_schemas.get(name) {
        if strict && existing != &lifted {
            return Err(SchemaExampleError::InvalidOpenApi {
                reason: format!(
                    "conflicting OpenAPI component schema definitions registered under identical name '{name}'"
                ),
            });
        }
    } else {
        named_schemas.insert(name.to_owned(), lifted.clone());
    }
    Ok(lifted)
}

fn build_media_type_object(schema: Value, example: Option<&Value>) -> Value {
    let mut media = Map::new();
    media.insert("schema".to_owned(), schema);
    if let Some(ex) = example {
        media.insert("example".to_owned(), ex.clone());
    }
    Value::Object(media)
}

fn build_operation_responses(
    route: &RouteMetadata,
    named_schemas: &mut BTreeMap<String, Value>,
    strict: bool,
) -> Result<Map<String, Value>, SchemaExampleError> {
    let mut grouped: BTreeMap<u16, Map<String, Value>> = BTreeMap::new();
    let mut has_non_error_status = false;

    for resp in &route.response_schemas {
        let code_num = resp.status.as_u16();
        // 1xx（如 101 Switching Protocols）、2xx 与 3xx 重定向均属于显式非错误响应，绝不误补 200。
        if (100..400).contains(&code_num) {
            has_non_error_status = true;
        }
        let lifted = register_and_lift_payload_schema(named_schemas, &resp.payload, strict)?;
        let is_null_204 = code_num == 204
            && lifted
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "null");
        let entry = grouped.entry(code_num).or_default();
        if !is_null_204 {
            entry.insert(
                resp.payload.content_type.to_string(),
                build_media_type_object(lifted, resp.payload.example.as_ref()),
            );
        }
    }

    let mut responses = Map::new();
    for (code_num, content_map) in grouped {
        let desc = StatusCode::from_u16(code_num)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("Response")
            .to_owned();
        let mut resp_obj = Map::new();
        resp_obj.insert("description".to_owned(), Value::String(desc));
        if !content_map.is_empty() {
            resp_obj.insert("content".to_owned(), Value::Object(content_map));
        }
        responses.insert(code_num.to_string(), Value::Object(resp_obj));
    }

    if !has_non_error_status {
        responses.insert(
            "200".to_owned(),
            json!({ "description": "Successful response" }),
        );
    }

    if matches!(route.access, AccessPolicy::Protected(_)) {
        responses.entry("401".to_owned()).or_insert_with(|| {
            json!({
                "description": "Unauthorized",
                "headers": {
                    "WWW-Authenticate": {
                        "description": "RFC 9110 authentication challenge",
                        "schema": { "type": "string" }
                    }
                },
                "content": {
                    "application/json": {
                        "schema": standard_error_schema(),
                        "example": {
                            "error": {
                                "code": "unauthorized",
                                "message": "missing or invalid authentication credentials",
                                "request_id": "req_00000000000000010000000000000001"
                            }
                        }
                    }
                }
            })
        });

        responses.entry("403".to_owned()).or_insert_with(|| {
            json!({
                "description": "Forbidden",
                "content": {
                    "application/json": {
                        "schema": standard_error_schema(),
                        "example": {
                            "error": {
                                "code": "forbidden",
                                "message": "insufficient permissions for this resource",
                                "request_id": "req_00000000000000010000000000000002"
                            }
                        }
                    }
                }
            })
        });
    }

    if route.request_schema.is_some() {
        responses.entry("422".to_owned()).or_insert_with(|| {
            json!({
                "description": "Unprocessable Entity",
                "content": {
                    "application/json": {
                        "schema": validation_error_schema(),
                        "example": {
                            "error": {
                                "code": "validation_failed",
                                "message": "request payload validation failed",
                                "request_id": "req_00000000000000010000000000000003",
                                "details": {
                                    "violations": [
                                        {
                                            "field": "field_name",
                                            "code": "invalid_value",
                                            "message": "field failed validation constraint"
                                        }
                                    ]
                                }
                            }
                        }
                    }
                }
            })
        });
    }

    Ok(responses)
}

fn infer_default_security_scheme(scheme: &str) -> Value {
    let lower = scheme.to_ascii_lowercase();
    if lower == "api_key" || lower == "apikey" || lower == "x-api-key" {
        json!({
            "type": "apiKey",
            "in": "header",
            "name": "X-API-Key"
        })
    } else {
        json!({
            "type": "http",
            "scheme": "bearer"
        })
    }
}

fn standard_error_schema() -> Value {
    json!({
        "type": "object",
        "required": ["error"],
        "properties": {
            "error": {
                "type": "object",
                "required": ["code", "message"],
                "properties": {
                    "code": { "type": "string" },
                    "message": { "type": "string" },
                    "request_id": { "type": "string" },
                    "details": {}
                }
            }
        }
    })
}

fn validation_error_schema() -> Value {
    json!({
        "type": "object",
        "required": ["error"],
        "properties": {
            "error": {
                "type": "object",
                "required": ["code", "message", "details"],
                "properties": {
                    "code": { "type": "string" },
                    "message": { "type": "string" },
                    "request_id": { "type": "string" },
                    "details": {
                        "type": "object",
                        "required": ["violations"],
                        "properties": {
                            "violations": {
                                "type": "array",
                                "items": FieldViolation::json_schema()
                            },
                            "truncated": { "type": "boolean" }
                        }
                    }
                }
            }
        }
    })
}

/// 通过公开 [`KastronAppBuilder`] 显式挂载 `GET /openapi.json` 与可选 `GET /docs` 路由。
///
/// 对非 [`AccessPolicy::Public`] 的受保护文档端点（含隐式 `HEAD`）强制附加
/// `Cache-Control: private, no-store`、`Vary: Authorization, X-API-Key` 与
/// `X-Content-Type-Options: nosniff`，防止共享代理缓存泄露内部契约。
pub fn mount_openapi_routes<S>(
    mut builder: KastronAppBuilder<S>,
    config: OpenApiConfig,
) -> KastronAppBuilder<S>
where
    S: Clone + Send + Sync + 'static,
{
    let routes_sink: Arc<OnceLock<Arc<[RouteMetadata]>>> = Arc::new(OnceLock::new());
    builder.route_snapshot_sinks.push(Arc::clone(&routes_sink));

    let is_protected = !matches!(config.access, AccessPolicy::Public);

    let mut excluded_ids = BTreeSet::new();
    if !config.include_self_routes {
        excluded_ids.insert(config.json_route_id.clone());
        if config.docs_path.is_some() {
            excluded_ids.insert(config.docs_route_id.clone());
        }
    }

    let cached_doc_bytes: Arc<OnceLock<Bytes>> = Arc::new(OnceLock::new());
    let info_for_json = config.info.clone();
    let json_spec = RouteSpec::get(
        config.json_route_id.clone(),
        config.json_path.clone(),
        config.access.clone(),
    )
    .summary("OpenAPI 3.1 specification")
    .tag("openapi");

    builder = builder.route(json_spec, move || {
        let routes_sink = Arc::clone(&routes_sink);
        let cached_doc_bytes = Arc::clone(&cached_doc_bytes);
        let info = info_for_json.clone();
        let excluded = excluded_ids.clone();
        async move {
            let bytes = cached_doc_bytes.get_or_init(|| {
                let snapshot = routes_sink.get().map(Arc::as_ref).unwrap_or(&[]);
                let doc = generate_openapi_from_routes(snapshot, &info, &excluded, false)
                    .unwrap_or_else(|_| json!({}));
                serde_json::to_vec(&doc)
                    .map(Bytes::from)
                    .unwrap_or_else(|_| Bytes::from_static(b"{}"))
            });
            let mut res = Response::new(Body::from(bytes.clone()));
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            docs_ui::apply_json_security_headers(res.headers_mut(), is_protected);
            Ok::<Response, KastronError>(res)
        }
    });

    if let Some(docs_path) = config.docs_path {
        let html = Bytes::from(docs_ui::render_docs_html(
            &config.info.title,
            &config.json_path,
            &config.docs_ui,
        ));
        let docs_ui_mode = config.docs_ui;
        let docs_spec = RouteSpec::get(config.docs_route_id, docs_path, config.access)
            .summary("Interactive API documentation")
            .tag("openapi");
        builder = builder.route(docs_spec, move || {
            let html = html.clone();
            let docs_ui_mode = docs_ui_mode.clone();
            async move {
                let mut res = Response::new(Body::from(html));
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                docs_ui::apply_docs_security_headers(
                    res.headers_mut(),
                    is_protected,
                    &docs_ui_mode,
                );
                Ok::<Response, KastronError>(res)
            }
        });
    }

    builder
}
