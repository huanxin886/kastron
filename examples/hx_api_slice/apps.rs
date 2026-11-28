//! `Hx-Api` 切片的两套对等应用实现：手写 Builder（`manual`）与过程宏（`macro_based`）。

use std::sync::Arc;

use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use kastron::{
    AccessPolicy, ApiKeyRecord, ApiKeyVerifier, ApiOk, DocsUiMode, InMemoryApiKeyStore, KastronApp,
    KastronResult, KastronSchema, KastronValidate, OpenApiConfig, OpenApiInfo, RouteGroup,
    RouteSpec, ValidatedJson, ValidationErrors, VerifiedCaller, mount_openapi_routes,
    validate_char_len, validate_range,
};

pub const SERVICE_NAME: &str = "hx-api";
pub const SERVICE_VERSION: &str = "1.0.0";
pub const ECHO_MAX_BODY_BYTES: usize = 4096;

// 演示凭据仅用于本地回环自检或回环 `--serve`；生产部署必须使用外部高熵密钥并经 TLS 终止代理。
pub const DEMO_KEY_ID: &str = "hx_demo";
pub const DEMO_KEY_SECRET: &str = "kastron_hx_demo_secret_2026";
pub const DEMO_SUBJECT: &str = "hx-demo-client";

pub const ROBOTS_TXT_BODY: &str = concat!(
    "# Hx-Api robots.txt (Kastron M1 slice)\n",
    "User-agent: *\n",
    "Allow: /\n",
    "Crawl-delay: 1\n",
    "Sitemap: /sitemap.xml\n",
);

fn build_robots_response() -> Response {
    let mut resp = Response::new(Body::from(ROBOTS_TXT_BODY));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn robots_txt_schema() -> Value {
    json!({ "type": "string", "description": "Plain-text robots exclusion policy" })
}

fn u8_schema_prop(desc: &str, example: u8, range: Option<(u8, u8)>) -> Value {
    let mut s = u8::json_schema();
    if let Value::Object(map) = &mut s {
        if let Some((min, max)) = range {
            map.insert("minimum".to_owned(), json!(min));
            map.insert("maximum".to_owned(), json!(max));
        }
        map.insert("description".to_owned(), json!(desc));
        map.insert("example".to_owned(), json!(example));
    }
    s
}

fn join_echo(message: &str, repeat: u8) -> String {
    (0..repeat).map(|_| message).collect::<Vec<_>>().join(" ")
}

pub fn openapi_info() -> OpenApiInfo {
    OpenApiInfo::new("Hx-Api Kastron M1 Slice", SERVICE_VERSION)
        .summary("Hx-Api representative endpoints powered by Kastron M1")
        .description("Equivalent manual builder and proc-macro definitions with OpenAPI 3.1.")
        .security_scheme(
            "api_key",
            json!({
                "type": "apiKey",
                "in": "header",
                "name": "X-API-Key",
                "description": "Format: <key_id>.<secret> via X-API-Key or Authorization: Bearer"
            }),
        )
}

fn openapi_config() -> OpenApiConfig {
    OpenApiConfig::new(openapi_info(), AccessPolicy::public()).docs_ui(DocsUiMode::InlineMinimal)
}

pub fn build_store(key_id: &str, secret: &str) -> Result<Arc<InMemoryApiKeyStore>, String> {
    let store = Arc::new(InMemoryApiKeyStore::new());
    store
        .insert(
            ApiKeyRecord::from_secret(key_id, secret)
                .with_subject(DEMO_SUBJECT)
                .with_scopes(["echo:write"]),
        )
        .map_err(|err| format!("failed to register api key '{key_id}': {err}"))?;
    Ok(store)
}

// -------------------------------------------------------------------------
// 实现 A：手写 Builder（显式 KastronSchema + KastronValidate + RouteSpec）
// -------------------------------------------------------------------------
pub mod manual {
    use super::*;

    #[derive(Clone, Debug, Serialize)]
    pub struct ManualHealthResponse {
        pub status: String,
        pub service: String,
        pub version: String,
    }

    impl KastronSchema for ManualHealthResponse {
        fn schema_name() -> &'static str {
            "HealthResponse"
        }
        fn json_schema() -> Value {
            json!({
                "type": "object",
                "required": ["status", "service", "version"],
                "properties": {
                    "status": { "type": "string", "description": "Service health state", "example": "ok" },
                    "service": { "type": "string", "description": "Service identifier", "example": "hx-api" },
                    "version": { "type": "string", "description": "API version", "example": "1.0.0" }
                }
            })
        }
        fn example() -> Option<Value> {
            Some(json!({ "status": "ok", "service": "hx-api", "version": "1.0.0" }))
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    pub struct ManualEchoRequest {
        pub message: String,
        pub repeat: u8,
    }

    impl KastronValidate for ManualEchoRequest {
        fn validate(&self) -> Result<(), ValidationErrors> {
            let mut errors = ValidationErrors::new();
            self.validate_with("", &mut errors);
            errors.into_result()
        }

        fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
            let field = |name: &str| {
                if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}.{name}")
                }
            };
            validate_char_len(&field("message"), &self.message, Some(1), Some(200), errors);
            validate_range(
                &field("repeat"),
                &self.repeat,
                Some(&1u8),
                Some(&5u8),
                errors,
            );
        }
    }

    impl KastronSchema for ManualEchoRequest {
        fn schema_name() -> &'static str {
            "EchoRequest"
        }
        fn json_schema() -> Value {
            json!({
                "type": "object",
                "required": ["message", "repeat"],
                "properties": {
                    "message": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 200,
                        "description": "Message to echo back",
                        "example": "hello kastron"
                    },
                    "repeat": u8_schema_prop("Repeat count (1..=5)", 2, Some((1, 5)))
                }
            })
        }
        fn example() -> Option<Value> {
            Some(json!({ "message": "hello kastron", "repeat": 2 }))
        }
    }

    #[derive(Clone, Debug, Serialize)]
    pub struct ManualEchoResponse {
        pub echoed: String,
        pub count: u8,
        pub caller: String,
    }

    impl KastronSchema for ManualEchoResponse {
        fn schema_name() -> &'static str {
            "EchoResponse"
        }
        fn json_schema() -> Value {
            json!({
                "type": "object",
                "required": ["echoed", "count", "caller"],
                "properties": {
                    "echoed": { "type": "string", "description": "Repeated message joined by spaces", "example": "hello kastron hello kastron" },
                    "count": u8_schema_prop("Applied repeat count", 2, None),
                    "caller": { "type": "string", "description": "Authenticated caller subject", "example": "hx-demo-client" }
                }
            })
        }
        fn example() -> Option<Value> {
            Some(
                json!({ "echoed": "hello kastron hello kastron", "count": 2, "caller": "hx-demo-client" }),
            )
        }
    }

    async fn robots_txt() -> Response {
        build_robots_response()
    }

    async fn health() -> ApiOk<ManualHealthResponse> {
        ApiOk::new(ManualHealthResponse {
            status: "ok".to_owned(),
            service: SERVICE_NAME.to_owned(),
            version: SERVICE_VERSION.to_owned(),
        })
    }

    async fn echo(
        caller: VerifiedCaller,
        ValidatedJson(input): ValidatedJson<ManualEchoRequest>,
    ) -> KastronResult<ApiOk<ManualEchoResponse>> {
        Ok(ApiOk::new(ManualEchoResponse {
            echoed: join_echo(&input.message, input.repeat),
            count: input.repeat,
            caller: caller.subject().to_owned(),
        }))
    }

    pub fn build_app(store: Arc<InMemoryApiKeyStore>) -> KastronApp {
        let verifier = ApiKeyVerifier::from_shared_store("api_key", store);
        let robots_spec = RouteSpec::get("seo.robots", "/robots.txt", AccessPolicy::public())
            .summary("Robots exclusion file")
            .tag("seo")
            .operation_id("getRobotsTxt")
            .response_schema_raw(
                StatusCode::OK,
                "text/plain; charset=utf-8",
                robots_txt_schema(),
                Some(json!(ROBOTS_TXT_BODY)),
            );
        let api_v1 = RouteGroup::new("/api/v1")
            .route(
                RouteSpec::get("api.v1.health", "/health", AccessPolicy::public())
                    .summary("Service health check")
                    .tags(["public", "v1"])
                    .operation_id("getHealth")
                    .response_schema::<ManualHealthResponse>(StatusCode::OK),
                health,
            )
            .route(
                RouteSpec::post("api.v1.echo", "/echo", AccessPolicy::protected("api_key"))
                    .summary("Authenticated echo endpoint")
                    .tags(["protected", "v1"])
                    .operation_id("postEcho")
                    .max_body_bytes(ECHO_MAX_BODY_BYTES)
                    .request_schema_validated::<ManualEchoRequest>()
                    .response_schema::<ManualEchoResponse>(StatusCode::OK),
                echo,
            );
        let builder = KastronApp::builder()
            .auth_verifier("api_key", verifier)
            .route(robots_spec, robots_txt)
            .group(api_v1);
        mount_openapi_routes(builder, openapi_config())
            .build()
            .expect("manual Hx-Api app configuration must be valid")
    }
}

// -------------------------------------------------------------------------
// 实现 B：宏 DX（`#[kastron::get/post]` + `#[kastron::schema]`）
// -------------------------------------------------------------------------
pub mod macro_based {
    use super::*;

    #[kastron::schema(name = "HealthResponse")]
    #[derive(Clone, Debug)]
    pub struct MacroHealthResponse {
        #[schema(example = "ok", description = "Service health state")]
        pub status: String,
        #[schema(example = "hx-api", description = "Service identifier")]
        pub service: String,
        #[schema(example = "1.0.0", description = "API version")]
        pub version: String,
    }

    #[kastron::schema(name = "EchoRequest")]
    #[derive(Clone, Debug)]
    pub struct MacroEchoRequest {
        #[validate(length(min = 1, max = 200))]
        #[schema(example = "hello kastron", description = "Message to echo back")]
        pub message: String,
        #[validate(range(min = 1, max = 5))]
        #[schema(example = 2, description = "Repeat count (1..=5)")]
        pub repeat: u8,
    }

    #[kastron::schema(name = "EchoResponse")]
    #[derive(Clone, Debug)]
    pub struct MacroEchoResponse {
        #[schema(
            example = "hello kastron hello kastron",
            description = "Repeated message joined by spaces"
        )]
        pub echoed: String,
        #[schema(example = 2, description = "Applied repeat count")]
        pub count: u8,
        #[schema(
            example = "hx-demo-client",
            description = "Authenticated caller subject"
        )]
        pub caller: String,
    }

    #[kastron::get(
        "/robots.txt",
        access = "public",
        id = "seo.robots",
        summary = "Robots exclusion file",
        tags = ["seo"],
        operation_id = "getRobotsTxt",
    )]
    async fn robots_txt() -> Response {
        build_robots_response()
    }

    #[kastron::get(
        "/health",
        access = "public",
        id = "api.v1.health",
        summary = "Service health check",
        tags = ["public", "v1"],
        operation_id = "getHealth",
        response_schema = (200, MacroHealthResponse),
    )]
    async fn health() -> ApiOk<MacroHealthResponse> {
        ApiOk::new(MacroHealthResponse {
            status: "ok".to_owned(),
            service: SERVICE_NAME.to_owned(),
            version: SERVICE_VERSION.to_owned(),
        })
    }

    #[kastron::post(
        "/echo",
        access = "api_key",
        id = "api.v1.echo",
        summary = "Authenticated echo endpoint",
        tags = ["protected", "v1"],
        operation_id = "postEcho",
        max_body_bytes = ECHO_MAX_BODY_BYTES,
        request_schema_validated = MacroEchoRequest,
        response_schema = (200, MacroEchoResponse),
    )]
    async fn echo(
        caller: VerifiedCaller,
        ValidatedJson(input): ValidatedJson<MacroEchoRequest>,
    ) -> KastronResult<ApiOk<MacroEchoResponse>> {
        Ok(ApiOk::new(MacroEchoResponse {
            echoed: join_echo(&input.message, input.repeat),
            count: input.repeat,
            caller: caller.subject().to_owned(),
        }))
    }

    pub fn build_app(store: Arc<InMemoryApiKeyStore>) -> KastronApp {
        let verifier = ApiKeyVerifier::from_shared_store("api_key", store);
        // 非 JSON 原生 text/plain 响应通过公开 RouteEntry::map_spec 显式补充自定义 Content-Type Schema。
        let robots_entry = robots_txt_route().map_spec(|spec| {
            spec.response_schema_raw(
                StatusCode::OK,
                "text/plain; charset=utf-8",
                robots_txt_schema(),
                Some(json!(ROBOTS_TXT_BODY)),
            )
        });
        let api_v1 = RouteGroup::new("/api/v1")
            .route_entry(health_route())
            .route_entry(echo_route());
        let builder = KastronApp::builder()
            .auth_verifier("api_key", verifier)
            .route_entry(robots_entry)
            .group(api_v1);
        mount_openapi_routes(builder, openapi_config())
            .build()
            .expect("macro Hx-Api app configuration must be valid")
    }
}
