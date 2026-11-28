//! Kastron M1 `Hx-Api` 切片真实等价性集成测试（手写 Builder vs 过程宏）：
//! - 完整对比响应状态码、全部非动态响应头集合与完整正文（仅排除动态 `x-request-id` 与按秒跳变的 `date`）；
//! - 交叉验证离线 `generate_openapi` / `try_generate_openapi` 与挂载 `GET /openapi.json` 一致；
//! - 独立断言固定 Schema/示例数量（4 / 4）、文档路径/组件集合、`/docs` 安全头与业务 handler 零调用。

mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use kastron::{
    AccessPolicy, ApiKeyVerifier, ApiOk, DocsUiMode, InMemoryApiKeyStore, KastronApp,
    KastronResult, KastronSchema, KastronValidate, OpenApiConfig, OpenApiInfo, RouteGroup,
    RouteSpec, State, ValidatedJson, ValidationErrors, VerifiedCaller, mount_openapi_routes,
    validate_char_len, validate_range,
};

const SERVICE_NAME: &str = "hx-api";
const SERVICE_VERSION: &str = "1.0.0";
const ECHO_MAX_BODY_BYTES: usize = 4096;
const ROBOTS_TXT_BODY: &str = "User-agent: *\nAllow: /\nCrawl-delay: 1\n";

#[derive(Clone, Default)]
pub(crate) struct InvocationCounters {
    pub(crate) robots: Arc<AtomicUsize>,
    pub(crate) health: Arc<AtomicUsize>,
    pub(crate) echo: Arc<AtomicUsize>,
}

impl InvocationCounters {
    fn total(&self) -> usize {
        self.robots.load(Ordering::SeqCst)
            + self.health.load(Ordering::SeqCst)
            + self.echo.load(Ordering::SeqCst)
    }
}

fn build_robots_response() -> Response {
    let mut resp = Response::new(Body::from(ROBOTS_TXT_BODY));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn robots_txt_schema() -> Value {
    json!({ "type": "string", "description": "Robots exclusion directives" })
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

fn slice_openapi_info() -> OpenApiInfo {
    OpenApiInfo::new("Hx-Api M1 Equivalence Spec", SERVICE_VERSION)
        .summary("Manual Builder vs Proc-Macro Equivalence")
        .security_scheme(
            "api_key",
            json!({ "type": "apiKey", "in": "header", "name": "X-API-Key" }),
        )
}

fn slice_openapi_config() -> OpenApiConfig {
    OpenApiConfig::new(slice_openapi_info(), AccessPolicy::public())
        .docs_ui(DocsUiMode::InlineMinimal)
}

// 切片 A：手写 Builder + 手写 KastronSchema / KastronValidate
mod manual_slice {
    use super::*;

    #[derive(Clone, Debug, Serialize)]
    pub struct ManualHealthOut {
        pub status: String,
        pub service: String,
        pub version: String,
    }

    impl KastronSchema for ManualHealthOut {
        fn schema_name() -> &'static str {
            "HxHealthResponse"
        }

        fn json_schema() -> Value {
            json!({
                "type": "object",
                "required": ["status", "service", "version"],
                "properties": {
                    "status": { "type": "string", "example": "ok", "description": "Health state" },
                    "service": { "type": "string", "example": "hx-api", "description": "Service name" },
                    "version": { "type": "string", "example": "1.0.0", "description": "Service version" }
                }
            })
        }

        fn example() -> Option<Value> {
            Some(json!({ "status": "ok", "service": "hx-api", "version": "1.0.0" }))
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    pub struct ManualEchoIn {
        pub message: String,
        pub repeat: u8,
    }

    impl KastronValidate for ManualEchoIn {
        fn validate(&self) -> Result<(), ValidationErrors> {
            let mut errs = ValidationErrors::new();
            self.validate_with("", &mut errs);
            errs.into_result()
        }

        fn validate_with(&self, prefix: &str, errs: &mut ValidationErrors) {
            let msg_field = if prefix.is_empty() {
                "message".to_owned()
            } else {
                format!("{prefix}.message")
            };
            let rep_field = if prefix.is_empty() {
                "repeat".to_owned()
            } else {
                format!("{prefix}.repeat")
            };
            validate_char_len(&msg_field, &self.message, Some(1), Some(200), errs);
            validate_range(&rep_field, &self.repeat, Some(&1u8), Some(&5u8), errs);
        }
    }

    impl KastronSchema for ManualEchoIn {
        fn schema_name() -> &'static str {
            "HxEchoRequest"
        }

        fn json_schema() -> Value {
            json!({
                "type": "object",
                "required": ["message", "repeat"],
                "properties": {
                    "message": { "type": "string", "minLength": 1, "maxLength": 200, "description": "Message to echo", "example": "hello" },
                    "repeat": u8_schema_prop("Repeat times", 2, Some((1, 5)))
                }
            })
        }

        fn example() -> Option<Value> {
            Some(json!({ "message": "hello", "repeat": 2 }))
        }
    }

    #[derive(Clone, Debug, Serialize)]
    pub struct ManualEchoOut {
        pub echoed: String,
        pub count: u8,
        pub caller: String,
    }

    impl KastronSchema for ManualEchoOut {
        fn schema_name() -> &'static str {
            "HxEchoResponse"
        }

        fn json_schema() -> Value {
            json!({
                "type": "object",
                "required": ["echoed", "count", "caller"],
                "properties": {
                    "echoed": { "type": "string", "description": "Echoed text", "example": "hello hello" },
                    "count": u8_schema_prop("Echo count", 2, None),
                    "caller": { "type": "string", "description": "Caller subject", "example": "svc-client" }
                }
            })
        }

        fn example() -> Option<Value> {
            Some(json!({ "echoed": "hello hello", "count": 2, "caller": "svc-client" }))
        }
    }

    async fn robots(State(counters): State<InvocationCounters>) -> Response {
        counters.robots.fetch_add(1, Ordering::SeqCst);
        build_robots_response()
    }

    async fn health(State(counters): State<InvocationCounters>) -> ApiOk<ManualHealthOut> {
        counters.health.fetch_add(1, Ordering::SeqCst);
        ApiOk::new(ManualHealthOut {
            status: "ok".to_owned(),
            service: SERVICE_NAME.to_owned(),
            version: SERVICE_VERSION.to_owned(),
        })
    }

    async fn echo(
        State(counters): State<InvocationCounters>,
        caller: VerifiedCaller,
        ValidatedJson(req): ValidatedJson<ManualEchoIn>,
    ) -> KastronResult<ApiOk<ManualEchoOut>> {
        counters.echo.fetch_add(1, Ordering::SeqCst);
        Ok(ApiOk::new(ManualEchoOut {
            echoed: join_echo(&req.message, req.repeat),
            count: req.repeat,
            caller: caller.subject().to_owned(),
        }))
    }

    pub fn build_app(
        verifier: ApiKeyVerifier<InMemoryApiKeyStore>,
        counters: InvocationCounters,
    ) -> KastronApp {
        let robots_spec = RouteSpec::get("seo.robots", "/robots.txt", AccessPolicy::public())
            .summary("Robots exclusion policy")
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
                    .summary("Health check")
                    .tags(["public", "v1"])
                    .operation_id("getHealth")
                    .response_schema::<ManualHealthOut>(StatusCode::OK),
                health,
            )
            .route(
                RouteSpec::post("api.v1.echo", "/echo", AccessPolicy::protected("api_key"))
                    .summary("Protected echo")
                    .tags(["protected", "v1"])
                    .operation_id("postEcho")
                    .max_body_bytes(ECHO_MAX_BODY_BYTES)
                    .request_schema_validated::<ManualEchoIn>()
                    .response_schema::<ManualEchoOut>(StatusCode::OK),
                echo,
            );
        let builder = KastronApp::builder_with_state::<InvocationCounters>()
            .auth_verifier("api_key", verifier)
            .route(robots_spec, robots)
            .group(api_v1);
        mount_openapi_routes(builder, slice_openapi_config())
            .build_with_state(counters)
            .expect("manual app must build")
    }
}

// 切片 B：宏构建（`#[kastron::get/post]` + `#[kastron::schema]`）
pub(crate) mod macro_slice {
    use super::*;

    #[kastron::schema(name = "HxHealthResponse")]
    #[derive(Clone, Debug)]
    pub struct MacroHealthOut {
        #[schema(example = "ok", description = "Health state")]
        pub status: String,
        #[schema(example = "hx-api", description = "Service name")]
        pub service: String,
        #[schema(example = "1.0.0", description = "Service version")]
        pub version: String,
    }

    #[kastron::schema(name = "HxEchoRequest")]
    #[derive(Clone, Debug)]
    pub struct MacroEchoIn {
        #[validate(length(min = 1, max = 200))]
        #[schema(example = "hello", description = "Message to echo")]
        pub message: String,
        #[validate(range(min = 1, max = 5))]
        #[schema(example = 2, description = "Repeat times")]
        pub repeat: u8,
    }

    #[kastron::schema(name = "HxEchoResponse")]
    #[derive(Clone, Debug)]
    pub struct MacroEchoOut {
        #[schema(example = "hello hello", description = "Echoed text")]
        pub echoed: String,
        #[schema(example = 2, description = "Echo count")]
        pub count: u8,
        #[schema(example = "svc-client", description = "Caller subject")]
        pub caller: String,
    }

    #[kastron::get(
        "/robots.txt",
        access = "public",
        id = "seo.robots",
        summary = "Robots exclusion policy",
        tags = ["seo"],
        operation_id = "getRobotsTxt",
        state = InvocationCounters,
    )]
    async fn robots(State(counters): State<InvocationCounters>) -> Response {
        counters.robots.fetch_add(1, Ordering::SeqCst);
        build_robots_response()
    }

    #[kastron::get(
        "/health",
        access = "public",
        id = "api.v1.health",
        summary = "Health check",
        tags = ["public", "v1"],
        operation_id = "getHealth",
        response_schema = (200, MacroHealthOut),
        state = InvocationCounters,
    )]
    async fn health(State(counters): State<InvocationCounters>) -> ApiOk<MacroHealthOut> {
        counters.health.fetch_add(1, Ordering::SeqCst);
        ApiOk::new(MacroHealthOut {
            status: "ok".to_owned(),
            service: SERVICE_NAME.to_owned(),
            version: SERVICE_VERSION.to_owned(),
        })
    }

    #[kastron::post(
        "/echo",
        access = "api_key",
        id = "api.v1.echo",
        summary = "Protected echo",
        tags = ["protected", "v1"],
        operation_id = "postEcho",
        max_body_bytes = ECHO_MAX_BODY_BYTES,
        request_schema_validated = MacroEchoIn,
        response_schema = (200, MacroEchoOut),
        state = InvocationCounters,
    )]
    async fn echo(
        State(counters): State<InvocationCounters>,
        caller: VerifiedCaller,
        ValidatedJson(req): ValidatedJson<MacroEchoIn>,
    ) -> KastronResult<ApiOk<MacroEchoOut>> {
        counters.echo.fetch_add(1, Ordering::SeqCst);
        Ok(ApiOk::new(MacroEchoOut {
            echoed: join_echo(&req.message, req.repeat),
            count: req.repeat,
            caller: caller.subject().to_owned(),
        }))
    }

    pub fn build_app(
        verifier: ApiKeyVerifier<InMemoryApiKeyStore>,
        counters: InvocationCounters,
    ) -> KastronApp {
        let robots_entry = robots_route().map_spec(|spec| {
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
        let builder = KastronApp::builder_with_state::<InvocationCounters>()
            .auth_verifier("api_key", verifier)
            .route_entry(robots_entry)
            .group(api_v1);
        mount_openapi_routes(builder, slice_openapi_config())
            .build_with_state(counters)
            .expect("macro app must build")
    }
}
